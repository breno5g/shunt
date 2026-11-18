"""NTLMv2: vetores da RFC 1320 e de [MS-NLMP] §4.2, mais o ldap3 e o OpenSSL como referência."""

import hashlib
import random
import shutil
import socket
import struct
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from ldap3.utils import ntlm as ldap3_ntlm

from alfandega.core import ntlm

RFC_1320 = [
    (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
    (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
    (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
    (b"message digest", "d9130a8164549fe818874806e1c7014b"),
    (b"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
    (
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "043f8582f241db351ce627e153e7f0e4",
    ),
    (b"1234567890" * 8, "e33b4ddc9c38f2199c3e7b164fcc0536"),
]

# [MS-NLMP] §4.2.4.3: as mensagens do exemplo NTLMv2 (usuário "User", domínio "Domain", senha
# "Password", estação "COMPUTER", desafio do servidor 0123456789abcdef, do cliente aa…aa, Time 0).
SPEC_CHALLENGE = bytes.fromhex("""
    4e 54 4c 4d 53 53 50 00 02 00 00 00 0c 00 0c 00
    38 00 00 00 33 82 8a e2 01 23 45 67 89 ab cd ef
    00 00 00 00 00 00 00 00 24 00 24 00 44 00 00 00
    06 00 70 17 00 00 00 0f 53 00 65 00 72 00 76 00
    65 00 72 00 02 00 0c 00 44 00 6f 00 6d 00 61 00
    69 00 6e 00 01 00 0c 00 53 00 65 00 72 00 76 00
    65 00 72 00 00 00 00 00
""")
SPEC_AUTHENTICATE = bytes.fromhex("""
    4e 54 4c 4d 53 53 50 00 03 00 00 00 18 00 18 00
    6c 00 00 00 54 00 54 00 84 00 00 00 0c 00 0c 00
    48 00 00 00 08 00 08 00 54 00 00 00 10 00 10 00
    5c 00 00 00 10 00 10 00 d8 00 00 00 35 82 88 e2
    05 01 28 0a 00 00 00 0f 44 00 6f 00 6d 00 61 00
    69 00 6e 00 55 00 73 00 65 00 72 00 43 00 4f 00
    4d 00 50 00 55 00 54 00 45 00 52 00 86 c3 50 97
    ac 9c ec 10 25 54 76 4a 57 cc cc 19 aa aa aa aa
    aa aa aa aa 68 cd 0a b8 51 e5 1c 96 aa bc 92 7b
    eb ef 6a 1c 01 01 00 00 00 00 00 00 00 00 00 00
    00 00 00 00 aa aa aa aa aa aa aa aa 00 00 00 00
    02 00 0c 00 44 00 6f 00 6d 00 61 00 69 00 6e 00
    01 00 0c 00 53 00 65 00 72 00 76 00 65 00 72 00
    00 00 00 00 00 00 00 00 c5 da d2 54 4f c9 79 90
    94 ce 1c e9 0b c9 d0 3e
""")
SPEC_NTOWF_V1 = "a4f49c406510bdcab6824ee7c30fd852"  # §4.2.2.1.2
SPEC_NTOWF_V2 = "0c868a403bfd7a93a3001ef22ef02e3f"  # §4.2.4.1.1
SPEC_NT_PROOF = "68cd0ab851e51c96aabc927bebef6a1c"  # §4.2.4.2.2

FILETIME_EPOCH = 11_644_473_600


def field(message: bytes, at: int) -> bytes:
    """Conteúdo apontado por um descritor (tamanho, máximo, posição) de [MS-NLMP] 2.2."""
    length, _, offset = struct.unpack_from("<HHI", message, at)
    return message[offset : offset + length]


def av(av_id: int, value: bytes) -> bytes:
    return struct.pack("<HH", av_id, len(value)) + value


def challenge_message(target_info: bytes, flags: int = 0xE28A8235) -> bytes:
    """Uma tipo 2 montada à mão, com versão (como a do Windows) e alvo "Server"."""
    name = "Server".encode("utf-16-le")
    return (
        b"NTLMSSP\x00"
        + struct.pack("<IHHII", 2, len(name), len(name), 56, flags)
        + bytes.fromhex("0123456789abcdef")
        + bytes(8)
        + struct.pack("<HHI", len(target_info), len(target_info), 56 + len(name))
        + bytes.fromhex("060070170000000f")
        + name
        + target_info
    )


SPEC_TARGET_INFO = field(SPEC_CHALLENGE, 40)
SPEC = ntlm.parse_challenge(SPEC_CHALLENGE)


def spec_authenticate(**overrides: Any) -> bytes:
    arguments: dict[str, Any] = {
        "username": "User",
        "password": "Password",
        "domain": "Domain",
        "workstation": "COMPUTER",
        "client_challenge": b"\xaa" * 8,
        "timestamp": 0,
    } | overrides
    return ntlm.authenticate_message(SPEC, **arguments)


class DescribeMd4:
    @pytest.mark.parametrize(("data", "digest"), RFC_1320)
    def test_matches_the_rfc_1320_test_suite(self, data: bytes, digest: str) -> None:
        assert ntlm.md4(data).hex() == digest

    def test_gives_the_nt_hash_of_the_spec_password(self) -> None:
        assert ntlm.md4("Password".encode("utf-16-le")).hex() == SPEC_NTOWF_V1

    def test_agrees_with_openssl_around_the_padding_boundaries(self, tmp_path: Path) -> None:
        if shutil.which("openssl") is None:
            pytest.skip("openssl não está instalado")
        files = []
        for size in range(0, 200):
            path = tmp_path / f"{size}.bin"
            path.write_bytes(bytes((size * 7 + i) % 256 for i in range(size)))
            files.append(path)
        command = ["openssl", "dgst", "-md4", "-r", "-provider", "legacy", "-provider", "default"]
        result = subprocess.run([*command, *files], capture_output=True, text=True, check=False)
        if result.returncode != 0:
            pytest.skip(f"o OpenSSL daqui não tem MD4: {result.stderr.strip()}")
        expected = [line.split()[0] for line in result.stdout.splitlines()]
        assert [ntlm.md4(path.read_bytes()).hex() for path in files] == expected


class DescribeSpecExample:
    """Valores publicados em [MS-NLMP] §4.2.4 (NTLMv2 Authentication)."""

    def test_parses_the_spec_challenge(self) -> None:
        assert SPEC.server_challenge == bytes.fromhex("0123456789abcdef")
        assert SPEC.flags == 0xE28A8233
        assert SPEC.target_name == "Server"
        assert SPEC.target_info == SPEC_TARGET_INFO and len(SPEC_TARGET_INFO) == 36

    def test_computes_the_spec_ntowfv2(self) -> None:
        assert ntlm.nt_owf_v2("User", "Password", "Domain").hex() == SPEC_NTOWF_V2

    def test_builds_the_spec_ntlmv2_response(self) -> None:
        message = spec_authenticate()
        nt_response = field(message, 20)
        assert nt_response[:16].hex() == SPEC_NT_PROOF
        assert nt_response == field(SPEC_AUTHENTICATE, 20)

    def test_carries_the_spec_domain_user_and_workstation(self) -> None:
        message = spec_authenticate()
        for at in (28, 36, 44):  # DomainName, UserName, Workstation
            assert field(message, at) == field(SPEC_AUTHENTICATE, at)

    def test_sends_no_lm_response_and_no_session_key(self) -> None:
        message = spec_authenticate()
        assert field(message, 12) == bytes(24)
        assert field(message, 52) == b""


@pytest.fixture
def ldap3_client(monkeypatch: pytest.MonkeyPatch) -> ldap3_ntlm.NtlmClient:
    """O NtlmClient do ldap3 com o desafio do exemplo; o MD4 dele vem do nosso (já conferido)."""
    real_new = hashlib.new

    class Md4:
        def __init__(self, data: bytes) -> None:
            self.data = data

        def digest(self) -> bytes:
            return ntlm.md4(self.data)

    def new(name: str, data: bytes = b"", **kwargs: Any) -> Any:
        return Md4(data) if name.lower() == "md4" else real_new(name, data, **kwargs)

    monkeypatch.setattr(hashlib, "new", new)
    monkeypatch.setattr(ldap3_ntlm, "urandom", lambda size: b"\x5c" * size)
    monkeypatch.setattr(ldap3_ntlm, "time", lambda: 1_700_000_000)
    client = ldap3_ntlm.NtlmClient("Domínio", "Usuária", "s3nha çá")
    client.create_negotiate_message()
    return client


def ldap3_time() -> int:
    return (1_700_000_000 + FILETIME_EPOCH) * 10_000_000


class DescribeAgainstLdap3:
    @pytest.mark.parametrize(
        ("user", "password", "domain"),
        [("User", "Password", "Domain"), ("Usuária", "s3nha çá", "Domínio"), ("x", "", "")],
    )
    def test_derives_the_same_ntowfv2(
        self, ldap3_client: ldap3_ntlm.NtlmClient, user: str, password: str, domain: str
    ) -> None:
        reference = ldap3_ntlm.NtlmClient(domain, user, password)
        assert ntlm.nt_owf_v2(user, password, domain) == reference.ntowf_v2()

    def test_builds_the_same_response_and_names(self, ldap3_client: ldap3_ntlm.NtlmClient) -> None:
        ldap3_client.parse_challenge_message(SPEC_CHALLENGE)
        reference = ldap3_client.create_authenticate_message()
        ours = ntlm.authenticate_message(
            SPEC,
            "Usuária",
            "s3nha çá",
            "Domínio",
            socket.gethostname(),  # o ldap3 manda o nome da máquina quando há VERSION
            client_challenge=b"\x5c" * 8,
            timestamp=ldap3_time(),
        )
        for at in (20, 28, 36, 44, 52):  # NtChallengeResponse, domínio, usuário, estação, chave
            assert field(ours, at) == field(reference, at)
        # Diferenças de propósito: o ldap3 manda LM vazio e repete todas as flags do servidor.
        assert field(reference, 12) == b"" and field(ours, 12) == bytes(24)

    def test_agrees_when_the_server_sends_a_timestamp(
        self, ldap3_client: ldap3_ntlm.NtlmClient
    ) -> None:
        stamp = struct.pack("<Q", ldap3_time())
        target_info = av(2, "DOM".encode("utf-16-le")) + av(1, "PRX".encode("utf-16-le"))
        target_info += av(7, stamp) + av(0, b"")
        message = challenge_message(target_info)
        ldap3_client.parse_challenge_message(message)
        reference = ldap3_client.create_authenticate_message()
        ours = ntlm.authenticate_message(
            ntlm.parse_challenge(message),
            "Usuária",
            "s3nha çá",
            "Domínio",
            socket.gethostname(),
            client_challenge=b"\x5c" * 8,
            timestamp=0,  # ignorado: vale o carimbo do servidor
        )
        assert field(ours, 20) == field(reference, 20)


class DescribeNegotiateMessage:
    def test_offers_unicode_ntlm_and_extended_security(self) -> None:
        message = ntlm.negotiate_message()
        assert message[:12] == b"NTLMSSP\x00\x01\x00\x00\x00"
        flags = struct.unpack_from("<I", message, 12)[0]
        wanted = ntlm.NEGOTIATE_UNICODE | ntlm.NEGOTIATE_NTLM
        assert flags & wanted == wanted and flags & ntlm.NEGOTIATE_EXTENDED_SESSIONSECURITY
        assert field(message, 16) == field(message, 24) == b""

    def test_can_carry_domain_and_workstation(self) -> None:
        message = ntlm.negotiate_message("EMPRESA", "ESTACAO")
        flags = struct.unpack_from("<I", message, 12)[0]
        supplied = ntlm.NEGOTIATE_OEM_DOMAIN_SUPPLIED | ntlm.NEGOTIATE_OEM_WORKSTATION_SUPPLIED
        assert flags & supplied == supplied
        assert (field(message, 16), field(message, 24)) == (b"EMPRESA", b"ESTACAO")

    def test_rejects_non_ascii_names(self) -> None:
        with pytest.raises(ValueError, match="ASCII"):
            ntlm.negotiate_message("DOMÍNIO")


def spec_with(offset: int, data: bytes) -> bytes:
    return SPEC_CHALLENGE[:offset] + data + SPEC_CHALLENGE[offset + len(data) :]


class DescribeParseChallenge:
    @pytest.mark.parametrize(
        "message",
        [
            b"",
            b"NTLMSSP\x00",
            SPEC_CHALLENGE[:47],
            b"XTLMSSP\x00" + SPEC_CHALLENGE[8:],
            spec_with(8, struct.pack("<I", 1)),  # é uma tipo 1
            spec_with(40, struct.pack("<HHI", 36, 36, 0x50)),  # target info passa do fim
            spec_with(12, struct.pack("<HHI", 12, 12, 0xFFFFFFF0)),  # nome muito além do fim
            SPEC_CHALLENGE[:-4],  # target info cortado no fim
            challenge_message(av(2, b"ab")),  # lista de atributos sem MsvAvEOL
            spec_with(0x46, struct.pack("<H", 0x40)),  # atributo maior que a lista
            challenge_message(av(7, b"\x01\x02\x03\x04") + av(0, b"")),  # carimbo de 4 bytes
        ],
    )
    def test_rejects_malformed_messages(self, message: bytes) -> None:
        with pytest.raises(ValueError):
            ntlm.parse_challenge(message)

    def test_never_fails_other_than_with_value_error_on_garbage(self) -> None:
        generator = random.Random(1320)
        for _ in range(3000):
            message = bytearray(SPEC_CHALLENGE[: generator.randrange(len(SPEC_CHALLENGE) + 1)])
            for _ in range(generator.randrange(4)):
                if message:
                    message[generator.randrange(len(message))] = generator.randrange(256)
            try:
                challenge = ntlm.parse_challenge(bytes(message))
                ntlm.authenticate_message(challenge, "u", "p", client_challenge=bytes(8))
            except ValueError:
                pass

    def test_accepts_a_challenge_without_target_info(self) -> None:
        challenge = ntlm.parse_challenge(challenge_message(b""))
        assert challenge.target_info == b""


class DescribeAuthenticateMessage:
    def test_prefers_the_servers_timestamp(self) -> None:
        stamp = struct.pack("<Q", 0x01D0_0000_1234_5678)
        challenge = ntlm.parse_challenge(challenge_message(av(7, stamp) + av(0, b"")))
        message = ntlm.authenticate_message(challenge, "u", "p", timestamp=99)
        blob = field(message, 20)[16:]
        assert blob[8:16] == stamp
        assert blob[28:-4] == challenge.target_info

    def test_uses_the_current_time_without_a_server_timestamp(self) -> None:
        blob = field(ntlm.authenticate_message(SPEC, "u", "p"), 20)[16:]
        stamp = struct.unpack_from("<Q", blob, 8)[0] / 10_000_000 - FILETIME_EPOCH
        assert abs(stamp - time.time()) < 5

    def test_draws_a_new_client_challenge_each_time(self) -> None:
        first, second = (field(ntlm.authenticate_message(SPEC, "u", "p"), 20) for _ in range(2))
        assert first[32:40] != second[32:40]

    def test_takes_the_domain_from_domain_backslash_user(self) -> None:
        assert spec_authenticate(username="Domain\\User", domain="") == spec_authenticate()

    def test_keeps_a_upn_as_the_user_name(self) -> None:
        message = spec_authenticate(username="ana@empresa.com.br", domain="")
        assert field(message, 36).decode("utf-16-le") == "ana@empresa.com.br"
        assert field(message, 28) == b""

    def test_claims_only_flags_it_honours(self) -> None:
        flags = struct.unpack_from("<I", spec_authenticate(), 60)[0]
        assert flags & ntlm.NEGOTIATE_UNICODE
        never = 0x40000000 | 0x02000000 | 0x20 | 0x10  # KEY_EXCH, VERSION, SEAL, SIGN
        assert flags & never == 0
        assert flags & ~SPEC.flags == 0

    def test_refuses_a_server_without_unicode(self) -> None:
        challenge = ntlm.parse_challenge(challenge_message(b"", flags=0x00000202))
        with pytest.raises(ValueError, match="Unicode"):
            ntlm.authenticate_message(challenge, "u", "p")
