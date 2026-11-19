"""Lado cliente do NTLMv2 ([MS-NLMP]): as mensagens tipo 1, 2 e 3.

Só o que um proxy HTTP precisa: resposta NTLMv2, sem LM/NTLMv1, sem troca de chave de sessão,
assinatura, selagem ou MIC. O domínio pode vir junto do usuário como "DOMINIO\\usuario"; já
"usuario@dominio" (UPN) segue inteiro como nome de usuário e domínio vazio, como faz o Windows.
"""

from __future__ import annotations

import hmac
import os
import struct
import time
from dataclasses import dataclass

from ..i18n import tr

SIGNATURE = b"NTLMSSP\x00"

# Flags de [MS-NLMP] 2.2.2.5.
NEGOTIATE_UNICODE = 0x00000001
NEGOTIATE_OEM = 0x00000002
REQUEST_TARGET = 0x00000004
NEGOTIATE_NTLM = 0x00000200
NEGOTIATE_OEM_DOMAIN_SUPPLIED = 0x00001000
NEGOTIATE_OEM_WORKSTATION_SUPPLIED = 0x00002000
NEGOTIATE_ALWAYS_SIGN = 0x00008000
NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
NEGOTIATE_TARGET_INFO = 0x00800000

_CLIENT_FLAGS = (
    NEGOTIATE_UNICODE
    | NEGOTIATE_OEM
    | REQUEST_TARGET
    | NEGOTIATE_NTLM
    | NEGOTIATE_ALWAYS_SIGN
    | NEGOTIATE_EXTENDED_SESSIONSECURITY
)
# Na tipo 3 só vão flags que este cliente cumpre: nada de KEY_EXCH, SIGN, SEAL ou VERSION.
_AUTHENTICATE_FLAGS = (_CLIENT_FLAGS & ~NEGOTIATE_OEM) | NEGOTIATE_TARGET_INFO

_AV_EOL = 0
_AV_TIMESTAMP = 7
_FILETIME_EPOCH = 11_644_473_600  # segundos entre 1601-01-01 (FILETIME) e 1970-01-01
_MASK = 0xFFFFFFFF


def _rotate_left(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (32 - shift))) & _MASK


_ROUND_THREE_ORDER = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)


def md4(data: bytes) -> bytes:
    """MD4 da RFC 1320; o hashlib não tem MD4 com o OpenSSL 3."""
    padding = b"\x80" + b"\x00" * ((55 - len(data)) % 64)
    message = data + padding + struct.pack("<Q", len(data) * 8 & 0xFFFFFFFFFFFFFFFF)
    state = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
    for start in range(0, len(message), 64):
        words = struct.unpack_from("<16I", message, start)
        a, b, c, d = state
        for step in range(48):
            stage, index = divmod(step, 16)
            if stage == 0:
                mixed, word, shift = (b & c) | (~b & d), index, (3, 7, 11, 19)[index % 4]
            elif stage == 1:
                mixed = ((b & c) | (b & d) | (c & d)) + 0x5A827999
                word, shift = (index % 4) * 4 + index // 4, (3, 5, 9, 13)[index % 4]
            else:
                mixed = (b ^ c ^ d) + 0x6ED9EBA1
                word, shift = _ROUND_THREE_ORDER[index], (3, 9, 11, 15)[index % 4]
            a, b, c, d = d, _rotate_left((a + mixed + words[word]) & _MASK, shift), b, c
        state = tuple((old + new) & _MASK for old, new in zip(state, (a, b, c, d), strict=True))
    return struct.pack("<4I", *state)


def _fields(payload_start: int, *values: bytes) -> tuple[bytes, bytes]:
    """Descritores (tamanho, tamanho máximo, posição) e o payload que eles apontam."""
    descriptors = b""
    offset = payload_start
    for value in values:
        if len(value) > 0xFFFF:
            raise ValueError(tr("Campo grande demais para uma mensagem NTLM"))
        descriptors += struct.pack("<HHI", len(value), len(value), offset)
        offset += len(value)
    return descriptors, b"".join(values)


def _oem(text: str) -> bytes:
    try:
        return text.encode("ascii")
    except UnicodeEncodeError as error:
        raise ValueError(
            tr("Na mensagem NTLM inicial, use só ASCII: {text!r}").format(text=text)
        ) from error


def negotiate_message(domain: str = "", workstation: str = "") -> bytes:
    """Mensagem tipo 1 (NEGOTIATE_MESSAGE, [MS-NLMP] 2.2.1.1); domínio e estação são opcionais."""
    flags = _CLIENT_FLAGS
    if domain:
        flags |= NEGOTIATE_OEM_DOMAIN_SUPPLIED
    if workstation:
        flags |= NEGOTIATE_OEM_WORKSTATION_SUPPLIED
    descriptors, payload = _fields(32, _oem(domain), _oem(workstation))
    return SIGNATURE + struct.pack("<II", 1, flags) + descriptors + payload


@dataclass(frozen=True)
class Challenge:
    """Mensagem tipo 2 (CHALLENGE_MESSAGE) já conferida."""

    server_challenge: bytes
    flags: int
    target_info: bytes  # pares AV como vieram, terminados em MsvAvEOL
    target_name: str


def _payload(message: bytes, descriptor_at: int) -> bytes:
    length, _, offset = struct.unpack_from("<HHI", message, descriptor_at)
    if length and offset + length > len(message):
        raise ValueError(tr("Mensagem de desafio NTLM truncada"))
    return message[offset : offset + length] if length else b""


def _av_pairs(target_info: bytes) -> dict[int, bytes]:
    """Pares AV ([MS-NLMP] 2.2.2.1); ValueError se a lista estiver truncada ou sem fim."""
    pairs: dict[int, bytes] = {}
    position = 0
    while position + 4 <= len(target_info):
        av_id, length = struct.unpack_from("<HH", target_info, position)
        position += 4
        if position + length > len(target_info):
            break
        if av_id == _AV_EOL:
            return pairs
        pairs.setdefault(av_id, target_info[position : position + length])
        position += length
    if target_info:
        raise ValueError(tr("Lista de atributos do desafio NTLM malformada"))
    return pairs


def _server_timestamp(target_info: bytes) -> bytes | None:
    stamp = _av_pairs(target_info).get(_AV_TIMESTAMP)
    if stamp is not None and len(stamp) != 8:
        raise ValueError(tr("Carimbo de tempo do desafio NTLM malformado"))
    return stamp


def parse_challenge(message: bytes) -> Challenge:
    """Lê a mensagem tipo 2 ([MS-NLMP] 2.2.1.2). Levanta ValueError se ela for malformada."""
    if len(message) < 48 or not message.startswith(SIGNATURE):
        raise ValueError(tr("Isto não é uma mensagem de desafio NTLM"))
    message_type, flags = struct.unpack_from("<I8xI", message, 8)
    if message_type != 2:
        raise ValueError(
            tr("Mensagem NTLM do tipo {message_type}, esperava o desafio (tipo 2)").format(
                message_type=message_type
            )
        )
    target_info = _payload(message, 40)
    _server_timestamp(target_info)  # confere a lista de atributos já aqui
    encoding = "utf-16-le" if flags & NEGOTIATE_UNICODE else "ascii"
    target_name = _payload(message, 12).decode(encoding, errors="replace")
    return Challenge(message[24:32], flags, target_info, target_name)


def _uppercase(text: str) -> str:
    # Letra a letra, como o Windows: "ß".upper() viraria "SS" e mudaria o hash.
    return "".join(upper if len(upper := letter.upper()) == 1 else letter for letter in text)


def _hmac_md5(key: bytes, data: bytes) -> bytes:
    return hmac.digest(key, data, "md5")


def nt_owf_v2(username: str, password: str, domain: str) -> bytes:
    """NTOWFv2 ([MS-NLMP] 3.3.2): a chave das respostas NTLMv2."""
    nt_hash = md4(password.encode("utf-16-le"))
    return _hmac_md5(nt_hash, (_uppercase(username) + domain).encode("utf-16-le"))


def _blob(challenge: Challenge, client_challenge: bytes, timestamp: int | None) -> bytes:
    """O "temp" de [MS-NLMP] 3.3.2, com o carimbo do servidor quando ele manda um."""
    stamp = _server_timestamp(challenge.target_info)
    if stamp is None:
        now = time.time_ns() // 100 + _FILETIME_EPOCH * 10_000_000
        stamp = struct.pack("<Q", now if timestamp is None else timestamp)
    return (
        b"\x01\x01"
        + bytes(6)
        + stamp
        + client_challenge
        + bytes(4)
        + challenge.target_info
        + bytes(4)
    )


def _split_domain(username: str, domain: str) -> tuple[str, str]:
    if not domain and "\\" in username:
        domain, username = username.split("\\", 1)
    return username, domain


def authenticate_message(
    challenge: Challenge,
    username: str,
    password: str,
    domain: str = "",
    workstation: str = "",
    *,
    client_challenge: bytes | None = None,
    timestamp: int | None = None,
) -> bytes:
    """Mensagem tipo 3 (AUTHENTICATE_MESSAGE, [MS-NLMP] 2.2.1.3) com resposta NTLMv2.

    `timestamp` é o "agora" em FILETIME (centenas de ns desde 1601), usado só quando o desafio
    não traz MsvAvTimestamp. Sem domínio, "DOMINIO\\usuario" é separado nas duas partes.
    """
    if not challenge.flags & NEGOTIATE_UNICODE:
        raise ValueError(tr("O servidor não aceitou NTLM em Unicode, que é o único suportado"))
    client_challenge = os.urandom(8) if client_challenge is None else client_challenge
    if len(client_challenge) != 8 or len(challenge.server_challenge) != 8:
        raise ValueError(tr("Os desafios NTLM têm 8 bytes"))
    username, domain = _split_domain(username, domain)
    blob = _blob(challenge, client_challenge, timestamp)
    proof = _hmac_md5(nt_owf_v2(username, password, domain), challenge.server_challenge + blob)
    descriptors, payload = _fields(
        64,
        bytes(24),  # LmChallengeResponse Z(24) sempre (3.1.5.1.2 pede isso havendo carimbo)
        proof + blob,
        domain.encode("utf-16-le"),
        username.encode("utf-16-le"),
        workstation.encode("utf-16-le"),
        b"",  # EncryptedRandomSessionKey: sem troca de chave
    )
    flags = challenge.flags & _AUTHENTICATE_FLAGS
    return SIGNATURE + struct.pack("<I", 3) + descriptors + struct.pack("<I", flags) + payload
