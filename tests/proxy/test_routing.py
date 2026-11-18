"""Proxies externos: a decisão de rota e o tráfego de verdade passando por eles."""

import http.client
import socket
import ssl
import subprocess
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from alfandega.core.settings import (
    DnsSpoof,
    DnsSpoofing,
    ExternalProxies,
    ExternalProxy,
    PortForward,
    Settings,
    Ssl,
)
from alfandega.core.settings import Proxy as ProxySettings
from alfandega.proxy.routing import Routing, is_bypassed, validate
from alfandega.proxy.upstream_relay import Route

from . import test_upstream_relay as relay_lab
from .conftest import Proxy, wait


@pytest.fixture
def lab() -> Iterator[relay_lab.Lab]:
    """Os servidores de teste do relay (origem, proxies HTTP/NTLM, SOCKS)."""
    servers = relay_lab.Lab()
    yield servers
    servers.stop()


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    folder = tmp_path_factory.mktemp("tls")
    cert, key = folder / "cert.pem", folder / "key.pem"
    subprocess.run(
        [
            *("openssl", "req", "-x509", "-newkey", "ec"),
            *("-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"),
            *("-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost"),
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


class _FakeRelay:
    def __init__(self) -> None:
        self.opened: list[tuple[str, Route, str, int]] = []

    def proxy_listener(self, route: Route) -> int:
        self.opened.append(("proxy", route, "", 0))
        return 40000 + len(self.opened)

    def fixed_listener(self, route: Route, host: str, port: int) -> int:
        self.opened.append(("fixed", route, host, port))
        return 40000 + len(self.opened)


BASIC_PROXY = ExternalProxy("proxy.empresa", 3128, "basic", "ana", "s3nha")
NTLM_PROXY = ExternalProxy("ntlm.empresa", 8080, "ntlm", "User", "Password", "Domain")
SOCKS_PROXY = ExternalProxy("socks.empresa", 1080)


class DescribeBypassList:
    @pytest.mark.parametrize(
        ("pattern", "host", "port", "expected"),
        [
            ("*.interno", "api.interno", 443, True),
            ("API.interno", "api.interno", 80, True),
            ("api.interno:8443", "api.interno", 8443, True),
            ("api.interno:8443", "api.interno", 443, False),
            ("*.interno", "interno", 80, False),
            ("", "qualquer", 80, False),
        ],
    )
    def test_matches_hosts_with_optional_port(
        self, pattern: str, host: str, port: int, expected: bool
    ) -> None:
        assert is_bypassed((pattern,), host, port) is expected


class DescribeValidation:
    def test_refuses_ntlm_for_socks_and_bad_ports(self) -> None:
        with pytest.raises(ValueError, match="SOCKS aceita só"):
            validate(ExternalProxies(socks=replace(SOCKS_PROXY, authentication="ntlm")))
        with pytest.raises(ValueError, match="porta inválida"):
            validate(ExternalProxies(http=replace(BASIC_PROXY, port=0)))


class DescribeRouting:
    def test_stays_regular_and_opens_nothing_without_external_proxies(self) -> None:
        relay, routing = _FakeRelay(), Routing()
        routing.apply(ExternalProxies(), relay)
        assert routing.mode() == "regular" and relay.opened == []

    def test_sends_basic_proxies_straight_and_ntlm_through_the_relay(self) -> None:
        relay, routing = _FakeRelay(), Routing()
        routing.apply(ExternalProxies(http=BASIC_PROXY, https=NTLM_PROXY), relay)
        assert routing.http_hop is not None and routing.https_hop is not None
        assert routing.http_hop.address == ("proxy.empresa", 3128)
        assert routing.http_hop.authorization == relay_lab.BASIC
        assert routing.https_hop.address[0] == "127.0.0.1"
        assert [(kind, route.kind) for kind, route, _, _ in relay.opened] == [
            ("proxy", "http"),
            ("proxy", "direct"),
        ]
        assert relay.opened[0][1].authentication == "ntlm"
        assert routing.mode() == f"upstream:http://127.0.0.1:{routing.https_hop.address[1]}"

    @pytest.mark.parametrize(
        ("forward", "bypass", "through_socks"),
        [
            (PortForward("tcp", destination_host="db", destination_port=5432), (), True),
            (PortForward("udp", destination_host="dns", destination_port=53), (), False),
            (PortForward("tcp", destination_host="db", destination_port=5432), ("db",), False),
        ],
    )
    def test_forwards_tcp_ports_through_the_socks_proxy(
        self, forward: PortForward, bypass: tuple[str, ...], through_socks: bool
    ) -> None:
        relay, routing = _FakeRelay(), Routing()
        routing.apply(ExternalProxies(socks=SOCKS_PROXY, bypass=bypass), relay)
        host, port = routing.forward_destination(forward, forward.destination_port)
        assert (host == "127.0.0.1") is through_socks
        if through_socks:
            assert relay.opened[-1][1:] == (Route("socks5", "socks.empresa", 1080), "db", 5432)
        else:
            assert (host, port) == (forward.destination_host, forward.destination_port)


# --- ponta a ponta -------------------------------------------------------------


def _settings(external: ExternalProxies) -> Settings:
    # *.test cai na origem local; a origem TLS é autoassinada.
    return Settings(
        proxy=ProxySettings(external=external),
        ssl=Ssl(ignore_server_errors=True),
        dns_spoofing=DnsSpoofing(items=(DnsSpoof("*.test", "127.0.0.1"),)),
    )


def _apply(proxy: Proxy, external: ExternalProxies) -> None:
    """Aplica e espera o proxy reabrir: trocar o modo do mitmproxy reabre o servidor."""
    old_port = proxy.port
    proxy.engine.apply_settings(_settings(external))
    proxy.port = wait(lambda: (port := proxy.engine.listen_port()) not in (None, old_port) and port)


def _plain(proxy: Proxy, host: str, port: int, path: str) -> int:
    client = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
    client.request("GET", f"http://{host}:{port}{path}")
    response = client.getresponse()
    response.read()
    return response.status


def _secure(proxy: Proxy, host: str, port: int, path: str) -> int:
    client = http.client.HTTPSConnection(
        "127.0.0.1", proxy.port, timeout=10, context=ssl._create_unverified_context()
    )
    client.set_tunnel(host, port)
    client.request("GET", path)
    response = client.getresponse()
    response.read()
    return response.status


def _local(name: str, proxy_port: int, **values: object) -> ExternalProxy:
    return ExternalProxy("127.0.0.1", proxy_port, **values)  # type: ignore[arg-type]


class DescribeExternalProxiesEndToEnd:
    def test_http_and_https_go_through_their_own_proxies_with_basic(
        self, proxy: Proxy, lab: relay_lab.Lab, certificate: tuple[Path, Path]
    ) -> None:
        origin, tls_origin = lab.origin(), lab.tls_origin(certificate)
        relay_lab.BasicProxy.seen = []
        basic = lab.proxy(relay_lab.BasicProxy)
        credentials = {"authentication": "basic", "username": "ana", "password": "s3nha"}
        http_proxy = ExternalProxy("127.0.0.1", basic, **credentials)  # type: ignore[arg-type]
        _apply(proxy, ExternalProxies(http=http_proxy, https=http_proxy))

        assert _plain(proxy, "api.test", origin, "/simples") == 200
        assert _secure(proxy, "seguro.test", tls_origin, "/tunel") == 200
        seen = relay_lab.BasicProxy.seen
        assert seen[0] == ("GET", f"http://127.0.0.1:{origin}/simples", relay_lab.BASIC)
        assert seen[1] == ("CONNECT", f"127.0.0.1:{tls_origin}", relay_lab.BASIC)
        assert relay_lab.Origin.targets == ["/simples", "/tunel"]

    def test_the_bypass_list_works_for_https_too(
        self, proxy: Proxy, lab: relay_lab.Lab, certificate: tuple[Path, Path]
    ) -> None:
        # Antes, a exceção num CONNECT derrubava o túnel (o mitmproxy exige um proxy ali).
        origin, tls_origin = lab.origin(), lab.tls_origin(certificate)
        plain_proxy = lab.proxy(relay_lab.Proxy)
        through = ExternalProxy("127.0.0.1", plain_proxy)
        _apply(proxy, ExternalProxies(http=through, https=through, bypass=("*.interno.test",)))

        assert _secure(proxy, "seguro.interno.test", tls_origin, "/direto") == 200
        assert _plain(proxy, "api.interno.test", origin, "/direto-http") == 200
        assert relay_lab.Proxy.seen == []
        assert _secure(proxy, "fora.test", tls_origin, "/pelo-proxy") == 200
        assert [method for method, _, _ in relay_lab.Proxy.seen] == ["CONNECT"]

    def test_without_an_https_proxy_tunnels_go_out_directly(
        self, proxy: Proxy, lab: relay_lab.Lab, certificate: tuple[Path, Path]
    ) -> None:
        origin, tls_origin = lab.origin(), lab.tls_origin(certificate)
        plain_proxy = lab.proxy(relay_lab.Proxy)
        _apply(proxy, ExternalProxies(http=ExternalProxy("127.0.0.1", plain_proxy)))

        assert _secure(proxy, "seguro.test", tls_origin, "/direto") == 200
        assert _plain(proxy, "api.test", origin, "/pelo-proxy") == 200
        assert [method for method, _, _ in relay_lab.Proxy.seen] == ["GET"]

    def test_authenticates_with_ntlm(
        self, proxy: Proxy, lab: relay_lab.Lab, certificate: tuple[Path, Path]
    ) -> None:
        origin, tls_origin = lab.origin(), lab.tls_origin(certificate)
        ntlm = lab.proxy(relay_lab.NtlmProxy)
        credentials = {
            "authentication": "ntlm",
            "username": "User",
            "password": "Password",
            "domain": "Domain",
        }
        through = ExternalProxy("127.0.0.1", ntlm, **credentials)  # type: ignore[arg-type]
        _apply(proxy, ExternalProxies(http=through, https=through))

        assert _plain(proxy, "api.test", origin, "/ntlm-http") == 200
        assert _secure(proxy, "seguro.test", tls_origin, "/ntlm-tunel") == 200
        assert relay_lab.NtlmProxy.outcomes == ["aceita", "aceita"]
        assert relay_lab.Origin.targets == ["/ntlm-http", "/ntlm-tunel"]

    def test_a_wrong_ntlm_password_gets_a_407(self, proxy: Proxy, lab: relay_lab.Lab) -> None:
        origin, ntlm = lab.origin(), lab.proxy(relay_lab.NtlmProxy)
        credentials = {"authentication": "ntlm", "username": "User", "password": "errada"}
        through = ExternalProxy("127.0.0.1", ntlm, **credentials)  # type: ignore[arg-type]
        _apply(proxy, ExternalProxies(http=through))
        assert _plain(proxy, "api.test", origin, "/x") == 407
        assert relay_lab.Origin.targets == []

    def test_forwarded_ports_go_through_the_socks_proxy(
        self, proxy: Proxy, lab: relay_lab.Lab
    ) -> None:
        origin, socks = lab.origin(), lab.socks((b"ana", b"s3nha"))
        with socket.create_server(("127.0.0.1", 0)) as probe:
            listen = probe.getsockname()[1]
        forward = PortForward(
            "tcp", listen_port=listen, destination_host="127.0.0.1", destination_port=origin
        )
        socks_proxy = ExternalProxy("127.0.0.1", socks, "basic", "ana", "s3nha")
        proxy.engine.apply_settings(
            Settings(
                proxy=ProxySettings(
                    external=ExternalProxies(socks=socks_proxy), port_forwards=(forward,)
                )
            )
        )

        def through_forward() -> int | None:
            try:
                client = http.client.HTTPConnection("127.0.0.1", listen, timeout=5)
                client.request("GET", "/pelo-socks")
                response = client.getresponse()
                response.read()
                return response.status
            except OSError:
                return None

        assert wait(through_forward) == 200
        assert relay_lab.Socks.requested == [(3, "127.0.0.1", origin)]
        assert relay_lab.Origin.targets == ["/pelo-socks"]

    def test_clients_of_our_socks_server_go_out_through_the_external_socks(
        self, proxy: Proxy, lab: relay_lab.Lab
    ) -> None:
        origin, upstream = lab.origin(), lab.socks()
        with socket.create_server(("127.0.0.1", 0)) as probe:
            our_socks = probe.getsockname()[1]
        external = ExternalProxies(socks=ExternalProxy("127.0.0.1", upstream))
        proxy.engine.apply_settings(
            Settings(
                proxy=ProxySettings(socks_enabled=True, socks_port=our_socks, external=external)
            )
        )

        def through_our_socks() -> bytes | None:
            try:
                connection = socket.create_connection(("127.0.0.1", our_socks), timeout=5)
            except OSError:
                return None  # o servidor SOCKS ainda está subindo
            with connection:
                connection.sendall(b"\x05\x01\x00")
                assert connection.recv(2) == b"\x05\x00"
                address = socket.inet_aton("127.0.0.1") + origin.to_bytes(2, "big")
                connection.sendall(b"\x05\x01\x00\x01" + address)
                assert connection.recv(10)[:2] == b"\x05\x00"
                connection.sendall(b"GET /pelo-socks-externo HTTP/1.1\r\nHost: x\r\n\r\n")
                return connection.recv(4096)

        reply = wait(through_our_socks)
        assert reply.startswith(b"HTTP/1.1 200")
        assert relay_lab.Socks.requested == [(3, "127.0.0.1", origin)]
        assert relay_lab.Origin.targets == ["/pelo-socks-externo"]
