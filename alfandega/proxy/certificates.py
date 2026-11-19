"""Certificados no estilo do Charles: exportar a CA raiz, usar um certificado de servidor
importado em vez do gerado e apresentar ao servidor um certificado de cliente por host.

Senhas e chaves privadas nunca vão para o log.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from mitmproxy import certs, tls

from ..core.location import wildcard_matches
from ..i18n import tr

log = logging.getLogger(__name__)

CA_FILE = "mitmproxy-ca.pem"
"""Chave e certificado da CA do mitmproxy, dentro da pasta `confdir` (~/.mitmproxy)."""

_CERTIFICATE_ENCODINGS = {
    ".pem": serialization.Encoding.PEM,
    ".crt": serialization.Encoding.PEM,
    ".cer": serialization.Encoding.DER,
    ".der": serialization.Encoding.DER,
}
_PKCS12_SUFFIXES = frozenset({".p12", ".pfx"})
# O `certs` do mitmproxy só casa o nome exato, "*.domínio" (qualquer nível abaixo) ou "*".
_SERVER_HOST = re.compile(r"\*|(\*\.)?[^*?=\s]+")
_CACHE_GLOB = "certificado-*.pem"


@dataclass(frozen=True)
class CertificateFile:
    host: str
    """Aceita curinga, ex.: *.exemplo.com (ou * para todos)."""
    path: str
    """PKCS#12 (.p12/.pfx) ou PEM com a chave privada e o certificado juntos."""
    password: str = field(default="", repr=False)


@dataclass(frozen=True)
class _Identity:
    """Uma entrada já aberta e validada."""

    key: pkcs12.PKCS12PrivateKeyTypes
    certificates: tuple[x509.Certificate, ...]
    """O do host primeiro, depois a cadeia que veio no arquivo."""
    usable_as_is: bool
    """PEM sem senha: o mitmproxy pode ler o próprio arquivo."""


# --- CA raiz ------------------------------------------------------------------


def export_root(ca_directory: Path, target: Path, password: str = "") -> None:
    """Grava a CA raiz do proxy em `target`, no formato do sufixo, como o Charles.

    .pem/.crt: certificado em PEM; .cer/.der: certificado em DER; .p12/.pfx: PKCS#12 com
    a chave privada e o certificado, protegido por `password` (obrigatória). A gravação é
    atômica e o que leva a chave fica só para o dono (0600). ValueError se não der.
    """
    suffix = target.suffix.lower()
    if suffix not in _CERTIFICATE_ENCODINGS and suffix not in _PKCS12_SUFFIXES:
        raise ValueError(
            tr("Formato não suportado: {name}. Use .pem, .crt, .cer, .der, .p12 ou .pfx.").format(
                name=target.name
            )
        )
    if suffix in _PKCS12_SUFFIXES and not password:
        raise ValueError(tr("Informe uma senha: o arquivo .p12 leva a chave privada da CA."))
    # O mitmproxy-ca.pem é o que o proxy usa de fato; os outros arquivos da pasta são
    # cópias que podem faltar (ex.: depois de importar uma CA própria).
    source = ca_directory / CA_FILE
    try:
        raw = source.read_bytes()
        certificate = x509.load_pem_x509_certificates(raw)[0]
    except OSError:
        raise ValueError(
            tr("Não achei a CA do proxy em {source}. Ligue o proxy uma vez para criá-la.").format(
                source=source
            )
        ) from None
    except ValueError:
        raise ValueError(
            tr("A CA em {source} não é um PEM válido.").format(source=source)
        ) from None
    if suffix in _CERTIFICATE_ENCODINGS:
        data, mode = certificate.public_bytes(_CERTIFICATE_ENCODINGS[suffix]), 0o644
    else:
        try:
            key = certs.load_pem_private_key(raw, None)
        except (TypeError, ValueError):  # TypeError: a chave tem senha (opção cert_passphrase)
            raise ValueError(
                tr("Não consegui ler a chave da CA em {source}.").format(source=source)
            ) from None
        encryption = serialization.BestAvailableEncryption(password.encode())
        data = pkcs12.serialize_key_and_certificates(None, key, certificate, None, encryption)
        mode = 0o600
    try:
        _write(target, data, mode)
    except OSError as error:
        raise ValueError(
            tr("Não consegui gravar {target}: {valor}").format(
                target=target, valor=error.strerror or error
            )
        ) from None


# --- certificados de servidor -------------------------------------------------


def server_certificate_options(
    entries: Sequence[CertificateFile], cache_directory: Path
) -> list[str]:
    """Valores para a opção `certs` do mitmproxy ("host=arquivo"), na ordem das entradas.

    O mitmproxy procura primeiro o nome exato, depois "*.pai", "*.avô"... e por fim "*";
    também registra cada certificado com o próprio CN e SANs. PEM sem senha vai como está;
    PKCS#12 (ou PEM com senha) é aberto e gravado sem senha em `cache_directory`, pasta só
    do Alfândega (0700, arquivos 0600), de onde sai o que sobrou de chamadas anteriores.
    ValueError, com o host e o arquivo, se alguma entrada não servir (sem efeito parcial).
    """
    loaded = [(entry, _load(entry)) for entry in entries]
    for entry, _ in loaded:
        if not _SERVER_HOST.fullmatch(entry.host.strip()):
            raise ValueError(
                tr(
                    "Certificado de {strip}: o curinga só vale no começo do host, como "
                    "*.exemplo.com (ou * para todos)."
                ).format(strip=entry.host.strip())
            )
    try:
        files = _cache(loaded, cache_directory)
    except OSError as error:
        raise ValueError(
            tr("Não consegui gravar os certificados em {cache_directory}: {valor}").format(
                cache_directory=cache_directory, valor=error.strerror or error
            )
        ) from None
    return [
        f"{entry.host.strip().lower()}={file}"
        for (entry, _), file in zip(loaded, files, strict=True)
    ]


def _cache(loaded: list[tuple[CertificateFile, _Identity]], directory: Path) -> list[Path]:
    """O arquivo que o mitmproxy deve ler para cada entrada; regrava a pasta de cache."""
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    files: list[Path] = []
    for entry, identity in loaded:
        if identity.usable_as_is:
            files.append(Path(entry.path).expanduser())
            continue
        digest = hashlib.sha256(f"{entry.host.strip()}\n{entry.path}".encode()).hexdigest()
        file = directory / f"certificado-{digest[:16]}.pem"
        _write(file, _pem(identity))
        files.append(file)
    for stale in set(directory.glob(_CACHE_GLOB)) - set(files):
        stale.unlink()
    return files


def _pem(identity: _Identity) -> bytes:
    key = identity.key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return key + b"".join(
        certificate.public_bytes(serialization.Encoding.PEM)
        for certificate in identity.certificates
    )


# --- certificados de cliente --------------------------------------------------


class ClientCertificates:
    """Addon do mitmproxy: apresenta ao servidor o certificado de cliente do host."""

    def __init__(self) -> None:
        self._identities: tuple[tuple[str, _Identity], ...] = ()

    def configure_entries(self, entries: Sequence[CertificateFile]) -> None:
        """Troca as entradas; vale a primeira cujo host casar com o servidor.

        Abre todas agora: senha errada ou chave de outro certificado dão ValueError aqui,
        nunca no handshake, e aí as entradas anteriores continuam valendo.
        """
        self._identities = tuple((entry.host.strip(), _load(entry)) for entry in entries)

    def tls_start_server(self, data: tls.TlsData) -> None:
        # Precisa vir depois do TlsConfig do mitmproxy: ele cria data.ssl_conn e já trocou
        # o SNI ausente pelo endereço do servidor.
        name = data.conn.sni or ""
        identity = next(
            (identity for host, identity in self._identities if wildcard_matches(host, name)),
            None,
        )
        if identity is None:
            return
        if data.ssl_conn is None:
            log.warning(
                "Sem certificado de cliente para %s: o addon foi registrado antes do TlsConfig.",
                name,
            )
            return
        # Vale só para esta conexão; o contexto (com o client_certs do mitmproxy, se houver)
        # é compartilhado e fica intacto. O OpenSSL guarda um certificado por tipo de chave:
        # o daqui substitui o do client_certs se forem do mesmo tipo; senão os dois ficam e,
        # no TLS 1.3, o servidor escolhe qual recebe.
        previous = data.ssl_conn.get_certificate(as_cryptography=True)
        if previous is not None and type(previous.public_key()) is not type(
            identity.key.public_key()
        ):
            log.warning(
                'O servidor %s pode receber o certificado da opção "Certificado de cliente (PEM '
                'ou pasta)" em vez do escolhido para ele: as chaves são de tipos diferentes '
                "(ex.: RSA e EC). Deixe o host em só um dos dois lugares.",
                name,
            )
        data.ssl_conn.use_certificate(identity.certificates[0])
        data.ssl_conn.use_privatekey(identity.key)


# --- leitura dos arquivos -----------------------------------------------------


def _load(entry: CertificateFile) -> _Identity:
    """Abre e valida a entrada. ValueError, com o host e o arquivo, se ela não servir."""
    host, path = entry.host.strip() or tr("(sem host)"), Path(entry.path).expanduser()
    try:
        identity = _identity(entry, path)
    except ValueError as error:
        raise ValueError(
            tr("Certificado de {host} ({path}): {error}.").format(host=host, path=path, error=error)
        ) from None
    _warn_if_out_of_validity(host, path, identity.certificates[0])
    return identity


def _identity(entry: CertificateFile, path: Path) -> _Identity:
    if not entry.host.strip():
        raise ValueError(tr("informe o host (ou * para todos)"))
    if not entry.path.strip():
        raise ValueError(tr("escolha o arquivo"))
    try:
        raw = path.read_bytes()
    except IsADirectoryError:
        raise ValueError(tr("é uma pasta; escolha o arquivo .p12, .pfx ou .pem")) from None
    except OSError as error:
        raise ValueError(
            tr("não consegui ler o arquivo ({valor})").format(valor=error.strerror or error)
        ) from None
    password = entry.password.encode() or None
    is_pem = b"-----BEGIN" in raw
    key, chain = _from_pem(raw, password) if is_pem else _from_pkcs12(raw, password)
    if chain[0].public_key() != key.public_key():
        raise ValueError(tr("a chave privada não é a do certificado"))
    return _Identity(key, chain, usable_as_is=is_pem and password is None)


def _from_pem(
    raw: bytes, password: bytes | None
) -> tuple[pkcs12.PKCS12PrivateKeyTypes, tuple[x509.Certificate, ...]]:
    if b"PRIVATE KEY-----" not in raw:
        raise ValueError(tr("o PEM não tem a chave privada; junte chave e certificado num arquivo"))
    try:
        key = certs.load_pem_private_key(raw, password)
    except TypeError:
        raise ValueError(tr("a chave privada tem senha; informe-a")) from None
    except ValueError:
        raise ValueError(tr("senha errada ou chave privada ilegível")) from None
    try:
        return key, tuple(x509.load_pem_x509_certificates(raw))
    except ValueError:
        raise ValueError(tr("o PEM não tem o certificado")) from None


def _from_pkcs12(
    raw: bytes, password: bytes | None
) -> tuple[pkcs12.PKCS12PrivateKeyTypes, tuple[x509.Certificate, ...]]:
    try:
        key, certificate, chain = pkcs12.load_key_and_certificates(raw, password)
    except ValueError:
        raise ValueError(
            tr("não abriu como PKCS#12: senha errada ou arquivo corrompido (ou não é .p12/.pem)")
        ) from None
    if key is None:
        raise ValueError(tr("o PKCS#12 não tem a chave privada"))
    if not isinstance(key, pkcs12.PKCS12PrivateKeyTypes):
        raise ValueError(tr("a chave privada não é de um tipo que assina no TLS"))
    if certificate is None:
        raise ValueError(tr("o PKCS#12 não tem o certificado"))
    return key, (certificate, *chain)


def _warn_if_out_of_validity(host: str, path: Path, certificate: x509.Certificate) -> None:
    """Não impede o uso (é ferramenta de teste), mas explica uma recusa do outro lado."""
    start, end = certificate.not_valid_before_utc, certificate.not_valid_after_utc
    if not start <= datetime.now(UTC) <= end:
        log.warning(
            "O certificado de %s (%s) está fora da validade: vale de %s a %s.",
            host,
            path,
            start.date(),
            end.date(),
        )


def _write(target: Path, data: bytes, mode: int = 0o600) -> None:
    """Grava num temporário ao lado e troca de nome: ou fica o arquivo inteiro, ou nada."""
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.")
    try:
        with os.fdopen(descriptor, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, target)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
