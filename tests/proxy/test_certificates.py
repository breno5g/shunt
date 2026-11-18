"""Certificados: exportar a CA, certificados de servidor importados e de cliente por host.

Tudo é gerado em tmp_path: uma CA, o certificado de servidor importado (seguro.test), o
da origem TLS (origem.local, para não se confundir com o importado) e os de cliente.
"""

import http.client
import http.server
import logging
import ssl
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from alfandega.core.settings import CertificateEntry, DnsSpoof, DnsSpoofing, Settings, Ssl
from alfandega.proxy.certificates import (
    CA_FILE,
    CertificateFile,
    ClientCertificates,
    export_root,
    server_certificate_options,
)

from .conftest import Origin, Proxy

PASSWORD = "senha-do-teste"
Key = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey


def _issue(name: str, key: Key, issuer: tuple[Key, x509.Certificate] | None) -> x509.Certificate:
    """Sem `issuer`, uma CA autoassinada; com ele, um certificado final para o host `name`."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    signer, issuer_name = (issuer[0], issuer[1].subject) if issuer else (key, subject)
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True)
    )
    if issuer:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False
        )
    return builder.sign(signer, hashes.SHA256())


def _pem(key: Key, certificate: x509.Certificate) -> bytes:
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return private + certificate.public_bytes(serialization.Encoding.PEM)


def _p12(key: Key, certificate: x509.Certificate) -> bytes:
    encryption = serialization.BestAvailableEncryption(PASSWORD.encode())
    return pkcs12.serialize_key_and_certificates(b"teste", key, certificate, None, encryption)


def _der(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.DER)


@dataclass(frozen=True)
class Pki:
    ca_key: ec.EllipticCurvePrivateKey
    ca: x509.Certificate
    ca_directory: Path
    """Pasta no formato do confdir do mitmproxy, com o mitmproxy-ca.pem."""
    ca_pem: Path
    origin_pem: Path
    server: x509.Certificate
    server_pem: Path
    server_p12: Path
    client: x509.Certificate
    client_pem: Path
    client_p12: Path
    other_client: x509.Certificate
    other_client_pem: Path


@pytest.fixture
def pki(tmp_path: Path) -> Pki:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _issue("CA de teste", ca_key, None)
    ca_directory = tmp_path / "confdir"
    ca_directory.mkdir()
    (ca_directory / CA_FILE).write_bytes(_pem(ca_key, ca))
    (tmp_path / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    issued: dict[str, x509.Certificate] = {}
    for name in ("origem.local", "seguro.test", "cliente", "outro-cliente"):
        key = ec.generate_private_key(ec.SECP256R1())
        issued[name] = certificate = _issue(name, key, (ca_key, ca))
        (tmp_path / f"{name}.pem").write_bytes(_pem(key, certificate))
        (tmp_path / f"{name}.p12").write_bytes(_p12(key, certificate))
    return Pki(
        ca_key=ca_key,
        ca=ca,
        ca_directory=ca_directory,
        ca_pem=tmp_path / "ca.pem",
        origin_pem=tmp_path / "origem.local.pem",
        server=issued["seguro.test"],
        server_pem=tmp_path / "seguro.test.pem",
        server_p12=tmp_path / "seguro.test.p12",
        client=issued["cliente"],
        client_pem=tmp_path / "cliente.pem",
        client_p12=tmp_path / "cliente.p12",
        other_client=issued["outro-cliente"],
        other_client_pem=tmp_path / "outro-cliente.pem",
    )


# --- ponta a ponta: origem TLS e cliente que passa pelo proxy -------------------------


class _MutualOrigin(Origin):
    """Origem que guarda o certificado de cliente (DER) de cada requisição."""

    seen: ClassVar[list[bytes]] = []

    def _handle(self) -> None:
        assert isinstance(self.connection, ssl.SSLSocket)
        self.seen.append(self.connection.getpeercert(binary_form=True) or b"")
        super()._handle()

    do_GET = _handle


@contextmanager
def _tls_origin(
    pki: Pki,
    client_ca: Path | None = None,
    maximum_version: ssl.TLSVersion = ssl.TLSVersion.MAXIMUM_SUPPORTED,
) -> Iterator[int]:
    """Servidor HTTPS local; com `client_ca`, só aceita cliente com certificado dessa CA."""
    _MutualOrigin.seen = []
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.maximum_version = maximum_version
    context.load_cert_chain(pki.origin_pem)
    if client_ca:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(client_ca)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MutualOrigin)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_port
    finally:
        server.shutdown()


def _through_tls(
    client: tuple[CertificateEntry, ...] = (), server: tuple[CertificateEntry, ...] = ()
) -> Settings:
    """Todo *.test vai para a origem local, que é autoassinada."""
    return Settings(
        ssl=Ssl(ignore_server_errors=True, client_certificates=client, server_certificates=server),
        dns_spoofing=DnsSpoofing(items=(DnsSpoof("*.test", "127.0.0.1"),)),
    )


@pytest.fixture(autouse=True)
def private_cache(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Os PKCS#12 abertos vão para o cache do Alfândega: nos testes, uma pasta temporária."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache-xdg"))


def _fetch(proxy: Proxy, host: str, port: int) -> tuple[int, x509.Certificate]:
    """Status de GET https://host:port/ pelo proxy e o certificado que o proxy apresentou."""
    client = http.client.HTTPSConnection(
        "127.0.0.1", proxy.port, timeout=10, context=ssl._create_unverified_context()
    )
    client.set_tunnel(host, port)
    try:
        client.connect()
        assert isinstance(client.sock, ssl.SSLSocket)
        presented = x509.load_der_x509_certificate(client.sock.getpeercert(binary_form=True) or b"")
        client.request("GET", "/")
        return client.getresponse().status, presented
    finally:
        client.close()


def _mitmproxy_ca(proxy: Proxy) -> x509.Certificate:
    confdir = proxy.engine._call(lambda: proxy.engine._master.options.confdir)
    return x509.load_pem_x509_certificates((Path(confdir).expanduser() / CA_FILE).read_bytes())[0]


# --- exportar a CA ----------------------------------------------------------------------


class DescribeExportRoot:
    @pytest.mark.parametrize("suffix", [".pem", ".crt", ".cer", ".der"])
    def test_writes_only_the_certificate(self, pki: Pki, tmp_path: Path, suffix: str) -> None:
        target = tmp_path / f"raiz{suffix}"
        export_root(pki.ca_directory, target)
        data = target.read_bytes()
        if suffix in (".pem", ".crt"):
            assert x509.load_pem_x509_certificate(data) == pki.ca
        else:
            assert x509.load_der_x509_certificate(data) == pki.ca
        assert b"PRIVATE KEY" not in data
        assert target.stat().st_mode & 0o777 == 0o644

    @pytest.mark.parametrize("suffix", [".p12", ".pfx"])
    def test_writes_key_and_certificate_readable_only_by_the_owner(
        self, pki: Pki, tmp_path: Path, suffix: str
    ) -> None:
        exports = tmp_path / "exportados"
        exports.mkdir()
        target = exports / f"raiz{suffix}"
        target.write_bytes(b"versao antiga")
        target.chmod(0o644)
        export_root(pki.ca_directory, target, PASSWORD)
        key, certificate, _ = pkcs12.load_key_and_certificates(
            target.read_bytes(), PASSWORD.encode()
        )
        assert certificate == pki.ca
        assert key is not None and key.public_key() == pki.ca_key.public_key()
        assert target.stat().st_mode & 0o777 == 0o600
        assert [path.name for path in exports.iterdir()] == [target.name]  # sem temporário

    def test_refuses_pkcs12_without_password(self, pki: Pki, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="Informe uma senha"):
            export_root(pki.ca_directory, tmp_path / "raiz.p12")
        assert not (tmp_path / "raiz.p12").exists()

    def test_refuses_an_unknown_format(self, pki: Pki, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match=r"Formato não suportado: raiz\.txt"):
            export_root(pki.ca_directory, tmp_path / "raiz.txt")

    def test_refuses_a_missing_ca(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="Não achei a CA do proxy"):
            export_root(tmp_path / "vazia", tmp_path / "raiz.pem")


# --- certificados de servidor -------------------------------------------------------


class DescribeServerCertificateOptions:
    def test_uses_plain_pem_as_is_and_decrypts_pkcs12_into_the_cache(
        self, pki: Pki, tmp_path: Path
    ) -> None:
        cache = tmp_path / "cache"
        entries = [
            CertificateFile("Seguro.test", str(pki.server_pem)),
            CertificateFile("*.curinga.test", str(pki.server_p12), PASSWORD),
        ]
        options = server_certificate_options(entries, cache)
        assert options[0] == f"seguro.test={pki.server_pem}"
        host, cached = options[1].split("=", 1)
        assert host == "*.curinga.test" and Path(cached).parent == cache
        assert cache.stat().st_mode & 0o777 == 0o700
        assert Path(cached).stat().st_mode & 0o777 == 0o600
        assert x509.load_pem_x509_certificate(Path(cached).read_bytes()) == pki.server
        assert server_certificate_options(entries, cache) == options  # nomes estáveis

    def test_removes_its_stale_files_but_nothing_else(self, pki: Pki, tmp_path: Path) -> None:
        cache = tmp_path / "cache"
        entry = CertificateFile("seguro.test", str(pki.server_p12), PASSWORD)
        cached = Path(server_certificate_options([entry], cache)[0].split("=", 1)[1])
        (cache / "do-usuario.pem").write_text("não é do Alfândega")
        assert server_certificate_options([], cache) == []
        assert not cached.exists() and (cache / "do-usuario.pem").exists()

    def test_refuses_wildcards_mitmproxy_cannot_match(self, pki: Pki, tmp_path: Path) -> None:
        entry = CertificateFile("api-*.exemplo.test", str(pki.server_pem))
        with pytest.raises(ValueError, match=r"api-\*\.exemplo\.test: o curinga só vale no começo"):
            server_certificate_options([entry], tmp_path / "cache")


class DescribeServerCertificatesEndToEnd:
    def test_presents_the_imported_certificate_only_to_matching_hosts(
        self, proxy: Proxy, pki: Pki, tmp_path: Path
    ) -> None:
        server = (
            CertificateEntry("seguro.test", str(pki.server_pem)),
            CertificateEntry("*.curinga.test", str(pki.server_p12), PASSWORD),
        )
        proxy.engine.apply_settings(_through_tls(server=server))
        with _tls_origin(pki) as port:
            exact = _fetch(proxy, "seguro.test", port)
            wildcard = _fetch(proxy, "api.v2.curinga.test", port)
            other = _fetch(proxy, "outro.test", port)
        assert exact == (200, pki.server)
        assert wildcard == (200, pki.server)
        assert other[0] == 200 and other[1] != pki.server
        assert other[1].issuer == _mitmproxy_ca(proxy).subject  # o gerado pelo proxy


# --- certificados de cliente -------------------------------------------------------


def _set_client_certs_option(proxy: Proxy, path: Path) -> None:
    """A opção do próprio mitmproxy (o Alfândega não a usa; só para ver quem vence)."""
    options = proxy.engine._master.options
    proxy.engine._call(lambda: options.update(client_certs=str(path)))


class DescribeClientCertificatesEndToEnd:
    def test_presents_the_certificate_of_the_matching_host(self, proxy: Proxy, pki: Pki) -> None:
        client = (
            CertificateEntry("p12.test", str(pki.client_p12), PASSWORD),
            CertificateEntry("pem.test", str(pki.client_pem)),
            CertificateEntry("*.curinga.test", str(pki.client_p12), PASSWORD),
            CertificateEntry("*", str(pki.other_client_pem)),  # a primeira que casa vale
        )
        proxy.engine.apply_settings(_through_tls(client=client))
        with _tls_origin(pki, client_ca=pki.ca_pem) as port:
            for host in ("p12.test", "pem.test", "api.curinga.test"):
                assert _fetch(proxy, host, port)[0] == 200
        assert _MutualOrigin.seen == [_der(pki.client)] * 3

    def test_a_host_without_certificate_gets_an_error_response(
        self, proxy: Proxy, pki: Pki
    ) -> None:
        client = (CertificateEntry("seguro.test", str(pki.client_pem)),)
        proxy.engine.apply_settings(_through_tls(client=client))
        # Em TLS 1.2 a origem recusa no próprio handshake. Em TLS 1.3 ela recusa depois dele,
        # e o mitmproxy 12 às vezes deixa o cliente esperando (também sem este addon).
        with _tls_origin(pki, pki.ca_pem, ssl.TLSVersion.TLSv1_2) as port:
            assert _fetch(proxy, "outro.test", port)[0] == 502
            assert _fetch(proxy, "seguro.test", port)[0] == 200
        assert _MutualOrigin.seen == [_der(pki.client)]

    def test_wins_over_the_mitmproxy_client_certs_option(self, proxy: Proxy, pki: Pki) -> None:
        client = (CertificateEntry("seguro.test", str(pki.client_pem)),)
        proxy.engine.apply_settings(_through_tls(client=client))
        _set_client_certs_option(proxy, pki.other_client_pem)
        with _tls_origin(pki, client_ca=pki.ca_pem) as port:
            for host in ("seguro.test", "outro.test"):
                assert _fetch(proxy, host, port)[0] == 200
        assert _MutualOrigin.seen == [_der(pki.client), _der(pki.other_client)]

    def test_warns_when_the_client_certs_option_has_another_key_type(
        self,
        proxy: Proxy,
        pki: Pki,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        (tmp_path / "rsa.pem").write_bytes(
            _pem(rsa_key, _issue("cliente-rsa", rsa_key, (pki.ca_key, pki.ca)))
        )
        client = (CertificateEntry("seguro.test", str(pki.client_pem)),)
        proxy.engine.apply_settings(_through_tls(client=client))
        _set_client_certs_option(proxy, tmp_path / "rsa.pem")
        with caplog.at_level(logging.WARNING), _tls_origin(pki, client_ca=pki.ca_pem) as port:
            _fetch(proxy, "seguro.test", port)
        assert "seguro.test pode receber o certificado da opção" in caplog.text


class DescribeClientCertificatesConfiguration:
    def test_a_wrong_password_fails_when_configuring(self, pki: Pki) -> None:
        entry = CertificateFile("seguro.test", str(pki.client_p12), "errada")
        with pytest.raises(ValueError, match="senha errada"):
            ClientCertificates().configure_entries([entry])

    def test_a_key_from_another_certificate_fails_when_configuring(
        self, pki: Pki, tmp_path: Path
    ) -> None:
        mismatched = tmp_path / "trocado.pem"
        mismatched.write_bytes(_pem(ec.generate_private_key(ec.SECP256R1()), pki.client))
        with pytest.raises(ValueError, match="a chave privada não é a do certificado"):
            ClientCertificates().configure_entries(
                [CertificateFile("seguro.test", str(mismatched))]
            )


# --- arquivos quebrados ou não confiáveis ---------------------------------------------


Configure = Callable[[Sequence[CertificateFile]], object]


class DescribeBrokenFiles:
    @pytest.fixture(params=["servidor", "cliente"])
    def configure(self, request: pytest.FixtureRequest, tmp_path: Path) -> Configure:
        if request.param == "servidor":
            return lambda entries: server_certificate_options(entries, tmp_path / "cache")
        return ClientCertificates().configure_entries

    def test_truncated_pkcs12(self, pki: Pki, tmp_path: Path, configure: Configure) -> None:
        truncated = tmp_path / "cortado.p12"
        truncated.write_bytes(pki.client_p12.read_bytes()[:200])
        with pytest.raises(ValueError, match=r"seguro\.test \(.*cortado\.p12\): não abriu como"):
            configure([CertificateFile("seguro.test", str(truncated), PASSWORD)])

    def test_pem_without_key(self, pki: Pki, tmp_path: Path, configure: Configure) -> None:
        only_certificate = tmp_path / "so-certificado.pem"
        only_certificate.write_bytes(pki.client.public_bytes(serialization.Encoding.PEM))
        with pytest.raises(ValueError, match="o PEM não tem a chave privada"):
            configure([CertificateFile("seguro.test", str(only_certificate))])

    def test_directory_instead_of_file(self, tmp_path: Path, configure: Configure) -> None:
        with pytest.raises(ValueError, match="é uma pasta; escolha o arquivo"):
            configure([CertificateFile("seguro.test", str(tmp_path))])


class DescribeCertificatesInTheSettings:
    def test_refuses_an_unusable_entry_and_keeps_the_previous_settings(
        self, proxy: Proxy, pki: Pki
    ) -> None:
        good = (CertificateEntry("seguro.test", str(pki.client_pem)),)
        proxy.engine.apply_settings(_through_tls(client=good))
        broken = (CertificateEntry("seguro.test", str(pki.client_p12), "senha errada"),)
        with pytest.raises(ValueError, match=r"seguro\.test"):
            proxy.engine.apply_settings(_through_tls(client=broken))
        with pytest.raises(ValueError, match="curinga só vale no começo"):
            odd_wildcard = (CertificateEntry("a*.test", str(pki.server_pem)),)
            proxy.engine.apply_settings(_through_tls(server=odd_wildcard))
        with _tls_origin(pki, client_ca=pki.ca_pem) as port:
            assert _fetch(proxy, "seguro.test", port)[0] == 200
        assert _MutualOrigin.seen == [_der(pki.client)]
