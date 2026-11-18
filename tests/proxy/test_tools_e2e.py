"""Ponta a ponta das ferramentas: cliente -> proxy com configurações -> servidor local."""

import http.client
import http.server
import os
import socket
import ssl
import subprocess
import threading
from pathlib import Path
from typing import ClassVar, cast

import pytest

from alfandega.core.location import Location
from alfandega.core.settings import (
    Advanced,
    Breakpoint,
    Breakpoints,
    DnsSpoof,
    DnsSpoofing,
    Highlight,
    HostFilter,
    LocalMap,
    MapLocal,
    MapRemote,
    Mirror,
    PortForward,
    Recording,
    RemoteMap,
    ReverseProxy,
    Rewrite,
    RewriteRule,
    RewriteSet,
    Scope,
    Settings,
    Ssl,
    View,
)
from alfandega.core.settings import (
    Proxy as ProxySettings,
)
from alfandega.proxy import tools as tools_module

from .conftest import Origin, Proxy, paths, wait, wait_paused

LOCALHOST = Location(host="127.0.0.*")


def _free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as server:
        return server.getsockname()[1]


class DescribeSettingsValidation:
    def test_rejects_invalid_settings_without_partial_effect(
        self, proxy: Proxy, origin: str
    ) -> None:
        blocking = HostFilter(enabled=True, locations=(LOCALHOST,))
        invalid = (
            Settings(block_list=blocking, advanced=Advanced(map_remote=("|falta-o-destino",))),
            Settings(block_list=blocking, dns_spoofing=DnsSpoofing(items=(DnsSpoof("a", "x"),))),
            Settings(block_list=blocking, proxy=ProxySettings(extra_modes=("modo-inexistente",))),
        )
        for settings in invalid:
            with pytest.raises(ValueError):
                proxy.engine.apply_settings(settings)
        assert proxy.fetch(f"{origin}/a")[0] == 200  # o bloqueio inválido não ficou valendo

    def test_applies_rules_in_mitmproxy_syntax(self, proxy: Proxy, origin: str) -> None:
        proxy.engine.apply_settings(Settings(advanced=Advanced(map_remote=("|/de$|/para",))))
        proxy.get(f"{origin}/de")
        assert paths() == ["/para"]


class DescribeBlockAndAllowLists:
    def test_block_list_answers_403_or_drops(self, proxy: Proxy, origin: str) -> None:
        proxy.engine.apply_settings(Settings(block_list=HostFilter(True, False, (LOCALHOST,))))
        assert proxy.fetch(f"{origin}/a")[0] == 403
        proxy.engine.apply_settings(Settings(block_list=HostFilter(True, True, (LOCALHOST,))))
        proxy.get_expecting_drop(f"{origin}/a")
        assert paths() == []
        assert [row.status for row in proxy.latest().values()] == ["403", "erro"]

    def test_block_list_can_target_a_path(self, proxy: Proxy, origin: str) -> None:
        only_ads = HostFilter(True, False, (Location(path="/ads/*"),))
        proxy.engine.apply_settings(Settings(block_list=only_ads))
        assert proxy.fetch(f"{origin}/ads/banner.js")[0] == 403
        assert proxy.fetch(f"{origin}/app.js")[0] == 200

    def test_allow_list_blocks_everything_else(self, proxy: Proxy, origin: str) -> None:
        others = HostFilter(True, False, (Location(host="outro.test"),))
        proxy.engine.apply_settings(Settings(allow_list=others))
        assert proxy.fetch(f"{origin}/a")[0] == 403
        with_local = HostFilter(True, False, (Location(host="outro.test"), LOCALHOST))
        proxy.engine.apply_settings(Settings(allow_list=with_local))
        assert proxy.fetch(f"{origin}/a")[0] == 200

    def test_disabled_lists_block_nothing(self, proxy: Proxy, origin: str) -> None:
        proxy.engine.apply_settings(Settings(block_list=HostFilter(False, False, (LOCALHOST,))))
        assert proxy.fetch(f"{origin}/a")[0] == 200


class DescribeHeaderTools:
    def test_no_caching_and_block_cookies_strip_both_directions(
        self, proxy: Proxy, origin: str
    ) -> None:
        proxy.engine.apply_settings(
            Settings(no_caching=Scope(enabled=True), block_cookies=Scope(enabled=True))
        )
        _, headers, _ = proxy.fetch(f"{origin}/a", {"If-None-Match": '"v1"', "Cookie": "a=1"})
        sent = Origin.received[0].headers
        assert "if-none-match" not in sent and "cookie" not in sent
        assert sent["cache-control"] == "no-cache"
        assert "etag" not in headers and "set-cookie" not in headers
        assert headers["cache-control"] == "no-cache"

    def test_tools_can_be_limited_to_selected_locations(self, proxy: Proxy, origin: str) -> None:
        only_api = Scope(True, True, (Location(path="/api/*"),))
        proxy.engine.apply_settings(Settings(block_cookies=only_api))
        proxy.fetch(f"{origin}/api/x", {"Cookie": "a=1"})
        proxy.fetch(f"{origin}/outra", {"Cookie": "a=1"})
        assert "cookie" not in Origin.received[0].headers
        assert Origin.received[1].headers["cookie"] == "a=1"


class DescribeDnsSpoofing:
    def test_redirects_but_keeps_the_host_header(self, proxy: Proxy, origin: str) -> None:
        port = origin.rsplit(":", 1)[1]
        spoofing = DnsSpoofing(items=(DnsSpoof("*.fantasia.test", "127.0.0.1"),))
        proxy.engine.apply_settings(Settings(dns_spoofing=spoofing))
        assert proxy.fetch(f"http://api.fantasia.test:{port}/a")[0] == 200
        assert Origin.received[0].headers["host"] == f"api.fantasia.test:{port}"

    def test_works_for_intercepted_https(self, proxy: Proxy, tmp_path: Path) -> None:
        key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
        subprocess.run(
            [
                *("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1"),
                *("-keyout", str(key), "-out", str(cert), "-subj", "/CN=seguro.test"),
            ],
            check=True,
            capture_output=True,
        )
        Origin.received = []
        server_names: list[str | None] = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.sni_callback = lambda _socket, name, _context: server_names.append(name)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_port

        proxy.engine.apply_settings(
            Settings(
                ssl=Ssl(ignore_server_errors=True),  # origem autoassinada
                dns_spoofing=DnsSpoofing(items=(DnsSpoof("seguro.test", "127.0.0.1"),)),
            )
        )
        try:
            client = http.client.HTTPSConnection(
                "127.0.0.1", proxy.port, timeout=10, context=ssl._create_unverified_context()
            )
            client.set_tunnel("seguro.test", port)
            client.request("GET", "/a")
            assert client.getresponse().read() == b'{"ok":true}'
        finally:
            server.shutdown()
        assert Origin.received[0].headers["host"] == f"seguro.test:{port}"
        assert "seguro.test" in server_names
        assert proxy.rows[-1].host == f"https://seguro.test:{port}"


class _FakeResolver:
    """Não dá para testar com um servidor DNS de verdade: a porta 53 exige root."""

    asked: ClassVar[list[tuple[list[str], str]]] = []

    def __init__(self, name_servers: list[str]) -> None:
        self.name_servers = name_servers

    async def lookup_ipv4(self, host: str) -> list[str]:
        self.asked.append((self.name_servers, host))
        if host == "quebrado.test":
            raise OSError("sem resposta")
        return ["127.0.0.1"] if host == "resolvido.test" else []


class DescribeExternalDns:
    @pytest.fixture(autouse=True)
    def fake_resolver(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _FakeResolver.asked = []
        monkeypatch.setattr(tools_module, "DnsResolver", _FakeResolver)

    def test_resolves_names_with_the_configured_servers(self, proxy: Proxy, origin: str) -> None:
        port = origin.rsplit(":", 1)[1]
        proxy.engine.apply_settings(Settings(proxy=ProxySettings(dns_servers=("9.9.9.9",))))
        assert proxy.fetch(f"http://resolvido.test:{port}/a")[0] == 200
        assert Origin.received[0].headers["host"] == f"resolvido.test:{port}"
        assert _FakeResolver.asked == [(["9.9.9.9"], "resolvido.test")]

    def test_leaves_ip_addresses_and_failed_lookups_alone(self, proxy: Proxy, origin: str) -> None:
        proxy.engine.apply_settings(Settings(proxy=ProxySettings(dns_servers=("9.9.9.9",))))
        assert proxy.fetch(f"{origin}/por-ip")[0] == 200
        assert _FakeResolver.asked == []
        assert proxy.fetch("http://quebrado.test/a")[0] == 502  # segue para o DNS do sistema

    def test_dns_spoofing_wins_over_the_external_resolver(self, proxy: Proxy, origin: str) -> None:
        port = origin.rsplit(":", 1)[1]
        spoofing = DnsSpoofing(items=(DnsSpoof("outro.test", "127.0.0.1"),))
        settings = Settings(proxy=ProxySettings(dns_servers=("9.9.9.9",)), dns_spoofing=spoofing)
        proxy.engine.apply_settings(settings)
        assert proxy.fetch(f"http://outro.test:{port}/a")[0] == 200
        assert _FakeResolver.asked == []

    def test_rejects_a_server_that_is_not_an_ip(self, proxy: Proxy) -> None:
        with pytest.raises(ValueError, match="Servidor DNS inválido"):
            proxy.engine.apply_settings(Settings(proxy=ProxySettings(dns_servers=("dns.x",))))


class DescribeMaps:
    def test_map_remote_sends_the_request_to_another_server(
        self, proxy: Proxy, origin: str
    ) -> None:
        port = origin.rsplit(":", 1)[1]
        rule = RemoteMap(
            Location(host="producao.test", path="/api/*"),
            Location("http", "127.0.0.1", port, "/v2/"),
        )
        proxy.engine.apply_settings(Settings(map_remote=MapRemote(items=(rule,))))
        assert proxy.fetch("http://producao.test/api/users?id=1")[0] == 200
        assert paths() == ["/v2/users?id=1"]

    def test_map_local_serves_a_file_and_falls_through_when_missing(
        self, proxy: Proxy, origin: str, tmp_path: Path
    ) -> None:
        (tmp_path / "app.json").write_text('{"local":true}')
        rule = LocalMap(Location(path="/static/*"), str(tmp_path))
        proxy.engine.apply_settings(Settings(map_local=MapLocal(items=(rule,))))

        status, headers, body = proxy.fetch(f"{origin}/static/app.json")
        assert (status, body) == (200, b'{"local":true}')
        assert headers["content-type"] == "application/json"
        assert paths() == []

        assert proxy.get(f"{origin}/static/nao-existe.json") == b'{"ok":true}'
        assert paths() == ["/static/nao-existe.json"]


class DescribeRewrite:
    def test_rewrites_request_and_response(self, proxy: Proxy, origin: str) -> None:
        rules = (
            RewriteRule(kind="Add Header", new_name="X-Role", new_value="admin"),
            RewriteRule(kind="Modify Query Param", match_name="debug", new_value="1"),
            RewriteRule(
                kind="Body",
                on_request=False,
                on_response=True,
                match_value="true",
                new_value="false",
            ),
            RewriteRule(kind="Response Status", new_value="418 Bule"),
        )
        only_api = RewriteSet(name="api", locations=(Location(path="/api/*"),), rules=rules)
        proxy.engine.apply_settings(Settings(rewrite=Rewrite(sets=(only_api,))))

        status, _, body = proxy.fetch(f"{origin}/api/x?debug=0")
        assert (status, body) == (418, b'{"ok":false}')
        sent = Origin.received[0]
        assert sent.headers["x-role"] == "admin" and sent.path == "/api/x?debug=1"

        status, _, body = proxy.fetch(f"{origin}/outra")
        assert (status, body) == (200, b'{"ok":true}')
        assert "x-role" not in Origin.received[1].headers


class DescribeMirror:
    def test_mirror_saves_response_bodies(self, proxy: Proxy, origin: str, tmp_path: Path) -> None:
        proxy.engine.apply_settings(Settings(mirror=Mirror(enabled=True, directory=str(tmp_path))))
        proxy.get(f"{origin}/pasta/arquivo.json?v=2")
        proxy.get(f"{origin}/pasta/")
        assert (tmp_path / "127.0.0.1/pasta/arquivo.json?v=2").read_bytes() == b'{"ok":true}'
        assert (tmp_path / "127.0.0.1/pasta/index").read_bytes() == b'{"ok":true}'


class _RedirectingOrigin(http.server.BaseHTTPRequestHandler):
    hosts: ClassVar[list[str]] = []

    def do_GET(self) -> None:
        self.hosts.append(self.headers["Host"])
        port = cast(http.server.HTTPServer, self.server).server_port
        self.send_response(302)
        self.send_header("Location", f"http://127.0.0.1:{port}/proximo")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


def _when_listening(port: int, path: str = "/") -> http.client.HTTPResponse:
    """Faz a requisição assim que a porta abrir (os modos extras sobem de forma assíncrona)."""

    def attempt() -> http.client.HTTPResponse | None:
        try:
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            client.request("GET", path, headers={"Host": f"meu-proxy:{port}"})
            response = client.getresponse()
            response.read()
            return response
        except OSError:
            return None

    return wait(attempt)


class DescribeProxyModes:
    def test_reverse_proxy_forwards_a_local_port(self, proxy: Proxy, origin: str) -> None:
        listen_port, origin_port = _free_port(), int(origin.rsplit(":", 1)[1])
        reverse = ReverseProxy("", listen_port, "127.0.0.1", origin_port, https=False)
        proxy.engine.apply_settings(Settings(proxy=ProxySettings(reverse_proxies=(reverse,))))
        assert _when_listening(listen_port, "/pelo-reverso").status == 200
        assert paths() == ["/pelo-reverso"]

    @pytest.mark.parametrize("preserve", [False, True])
    def test_reverse_proxy_rewrites_redirects_and_chooses_the_host_header(
        self, proxy: Proxy, preserve: bool
    ) -> None:
        _RedirectingOrigin.hosts = []
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectingOrigin)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        listen_port, origin_port = _free_port(), server.server_port
        reverse = ReverseProxy(
            "127.0.0.1", listen_port, "127.0.0.1", origin_port, https=False, preserve_host=preserve
        )
        proxy.engine.apply_settings(Settings(proxy=ProxySettings(reverse_proxies=(reverse,))))
        try:
            response = _when_listening(listen_port)
        finally:
            server.shutdown()
        assert response.getheader("Location") == f"http://meu-proxy:{listen_port}/proximo"
        expected_host = f"meu-proxy:{listen_port}" if preserve else f"127.0.0.1:{origin_port}"
        assert _RedirectingOrigin.hosts == [expected_host]

    def test_redirects_are_left_alone_when_asked(self, proxy: Proxy) -> None:
        _RedirectingOrigin.hosts = []
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectingOrigin)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        listen_port, origin_port = _free_port(), server.server_port
        reverse = ReverseProxy(
            "", listen_port, "127.0.0.1", origin_port, https=False, rewrite_redirects=False
        )
        proxy.engine.apply_settings(Settings(proxy=ProxySettings(reverse_proxies=(reverse,))))
        try:
            response = _when_listening(listen_port)
        finally:
            server.shutdown()
        assert response.getheader("Location") == f"http://127.0.0.1:{origin_port}/proximo"

    def test_a_port_range_forwards_each_port(self, proxy: Proxy, origin: str) -> None:
        origin_port = int(origin.rsplit(":", 1)[1])
        first = _free_port()
        forward = PortForward(
            "tcp", "", first, first + 1, destination_host="127.0.0.1", destination_port=origin_port
        )
        proxy.engine.apply_settings(Settings(proxy=ProxySettings(port_forwards=(forward,))))
        assert _when_listening(first, "/primeira").status == 200
        assert paths() == ["/primeira"]


class DescribeBreakpointsByLocation:
    def test_pauses_only_the_configured_phase_and_location(self, proxy: Proxy, origin: str) -> None:
        on_api = Breakpoint(Location(path="/api/*"), request=True, response=False)
        proxy.engine.apply_settings(Settings(breakpoints=Breakpoints(items=(on_api,))))
        assert proxy.get(f"{origin}/livre") == b'{"ok":true}'

        client = threading.Thread(target=proxy.get, args=(f"{origin}/api/x",))
        client.start()
        paused = wait_paused(proxy)
        assert paths() == ["/livre"]
        proxy.engine.resume(paused.id, proxy.engine.detail(paused.id).request, "")
        client.join(timeout=5)
        assert not client.is_alive() and paths() == ["/livre", "/api/x"]

    def test_does_nothing_while_breakpoints_are_disabled(self, proxy: Proxy, origin: str) -> None:
        everywhere = Breakpoints(enabled=False, items=(Breakpoint(Location()),))
        proxy.engine.apply_settings(Settings(breakpoints=everywhere))
        assert proxy.get(f"{origin}/a") == b'{"ok":true}'


class DescribeRecordingAndView:
    def test_ignored_locations_are_proxied_but_not_recorded(
        self, proxy: Proxy, origin: str
    ) -> None:
        recording = Recording(ignore=(Location(path="/ruido/*"),))
        proxy.engine.apply_settings(Settings(recording=recording))
        proxy.get(f"{origin}/ruido/ping")
        proxy.get(f"{origin}/util")
        assert paths() == ["/ruido/ping", "/util"]
        assert [row.path for row in proxy.latest().values()] == ["/util"]

    def test_oldest_flows_are_dropped_past_the_limit(self, proxy: Proxy, origin: str) -> None:
        proxy.engine.apply_settings(Settings(recording=Recording(max_flows=2)))
        for name in ("a", "b", "c"):
            proxy.get(f"{origin}/{name}")
        first = next(row.id for row in proxy.rows if row.path == "/a")
        assert proxy.removed == [{first}]
        with pytest.raises(KeyError):
            proxy.engine.detail(first)

    def test_rows_carry_focus_highlight_type_and_notes(self, proxy: Proxy, origin: str) -> None:
        view = View(
            focused=(LOCALHOST,),
            highlights=(Highlight(Location(path="/api/*"), color="verde"),),
        )
        proxy.engine.apply_settings(Settings(view=view))
        proxy.get(f"{origin}/api/x")
        proxy.get(f"{origin}/outra")
        api, other = (proxy.latest()[row_id] for row_id in proxy.latest())
        assert (api.focused, api.color, api.content_type) == (True, "verde", "application/json")
        assert (other.focused, other.color) == (True, "")

        proxy.engine.set_notes(api.id, "investigar")
        assert proxy.latest()[api.id].notes == "investigar"
        assert proxy.engine.detail(api.id).notes == "investigar"

    def test_client_process_writes_the_process_into_the_notes(
        self, proxy: Proxy, origin: str
    ) -> None:
        proxy.engine.apply_settings(Settings(client_process=Scope(enabled=True)))
        proxy.get(f"{origin}/a")
        assert proxy.rows[-1].notes.startswith("Processo: ")
        assert proxy.rows[-1].notes.endswith(f"({os.getpid()})")


class DescribeFlowUtilities:
    def test_diff_shows_what_changed_between_two_exchanges(self, proxy: Proxy, origin: str) -> None:
        proxy.get(f"{origin}/a")
        proxy.get(f"{origin}/b")
        first, second = proxy.latest()
        diff = proxy.engine.diff(first, second)
        assert f"-GET {origin}/a HTTP/1.1" in diff and f"+GET {origin}/b HTTP/1.1" in diff
        assert proxy.engine.diff(first, first) == "As duas trocas são idênticas."

    def test_remove_forgets_flows_and_releases_paused_ones(self, proxy: Proxy, origin: str) -> None:
        proxy.get(f"{origin}/a")
        kept = proxy.rows[-1].id
        proxy.engine.set_breakpoint("~q")
        client = threading.Thread(target=proxy.get, args=(f"{origin}/b",))
        client.start()
        paused = wait_paused(proxy)
        proxy.engine.remove({paused.id})
        client.join(timeout=5)
        assert not client.is_alive() and paths() == ["/a", "/b"]
        assert proxy.engine.clear() == set() and kept in proxy.latest()
        assert proxy.removed == [{paused.id}, {kept}]
        proxy.engine.remove({"id-que-nao-existe"})
        assert proxy.removed[-1] == set()

    def test_session_can_save_only_some_flows(
        self, proxy: Proxy, origin: str, tmp_path: Path
    ) -> None:
        proxy.get(f"{origin}/a")
        proxy.get(f"{origin}/b")
        first = next(iter(proxy.latest()))
        assert proxy.engine.save_session(tmp_path / "um.har", only={first}) == 1
