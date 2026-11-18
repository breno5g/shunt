import os
import socket
from pathlib import Path

import pytest
from mitmproxy import connection, http
from mitmproxy.test import tutils

from alfandega.core.location import Location
from alfandega.core.settings import (
    DnsSpoof,
    DnsSpoofing,
    LocalMap,
    MapRemote,
    PortForward,
    Proxy,
    Recording,
    RemoteMap,
    ReverseProxy,
    Rewrite,
    RewriteRule,
    RewriteSet,
    Settings,
    Ssl,
)
from alfandega.proxy.client_process import process_of_local_port
from alfandega.proxy.options import mitmproxy_options, proxy_modes
from alfandega.proxy.rewrite import target_of
from alfandega.proxy.tools import (
    Tools,
    local_file,
    map_remote,
    mirror_path,
    rewrite_redirect,
    validate,
)


def _request(url: str) -> http.Request:
    request = tutils.treq()
    request.url = url
    request.headers["Host"] = request.host
    return request


def _mapped(rule: RemoteMap, url: str) -> str | None:
    request = _request(url)
    return request.url if map_remote(rule, request, target_of(request)) else None


class DescribeMapRemote:
    """Comportamento conferido contra o Charles em tests/differential/test_map_remote.py."""

    def test_ignores_requests_that_do_not_match(self) -> None:
        rule = RemoteMap(Location(host="a.com"), Location(host="b.com"))
        assert _mapped(rule, "http://outro.com/x") is None

    def test_maps_only_the_host_and_keeps_path_and_query(self) -> None:
        rule = RemoteMap(Location(host="a.com"), Location(host="b.com"))
        assert _mapped(rule, "http://a.com/x/y?q=1") == "http://b.com/x/y?q=1"

    @pytest.mark.parametrize(
        ("source", "destination", "request_path", "mapped_path"),
        [
            ("/api/*", "/v2/", "/api/users/7", "/v2/users/7"),
            ("/api/*", "/v2", "/api/users/7", "/v2users/7"),
            ("/api/*", "/fixed.json", "/api/users/7", "/fixed.jsonusers/7"),
            ("/api/", "/v2/", "/api/", "/v2/"),
            ("/old.json", "/v2/", "/old.json", "/v2/"),
            ("/app.js", "/debug/app.dev.js", "/app.js", "/debug/app.dev.js"),
            ("/*.php", "/scripts/", "/sub/page.php", "/scripts/sub/page.php"),
            ("/a/*/c", "/z/", "/a/b/c", "/z/"),
            ("", "/v2/", "/x/y", "/v2/x/y"),
        ],
    )
    def test_composes_the_destination_path(
        self, source: str, destination: str, request_path: str, mapped_path: str
    ) -> None:
        rule = RemoteMap(Location(host="a.com", path=source), Location(path=destination))
        assert _mapped(rule, f"http://a.com{request_path}") == f"http://a.com{mapped_path}"

    def test_treats_a_trailing_star_in_the_destination_as_a_wildcard(self) -> None:
        # Diferença deliberada: o Charles mandaria "/v2/*users/7" ao servidor.
        rule = RemoteMap(Location(path="/api/*"), Location(path="/v2/*"))
        assert _mapped(rule, "http://a.com/api/users/7") == "http://a.com/v2/users/7"

    def test_keeps_the_port_unless_it_was_the_default_of_the_old_protocol(self) -> None:
        to_https = RemoteMap(Location(host="a.com"), Location(protocol="https"))
        assert _mapped(to_https, "http://a.com/x") == "https://a.com/x"
        assert _mapped(to_https, "http://a.com:8080/x") == "https://a.com:8080/x"
        host_only = RemoteMap(Location(host="a.com"), Location(host="b.com"))
        assert _mapped(host_only, "http://a.com:8080/x") == "http://b.com:8080/x"
        explicit = RemoteMap(Location(host="a.com"), Location("http", "localhost", "3000"))
        assert _mapped(explicit, "https://a.com/x") == "http://localhost:3000/x"

    def test_appends_the_destination_query_to_the_original(self) -> None:
        rule = RemoteMap(Location(host="a.com"), Location(query="fixed=1"))
        assert _mapped(rule, "http://a.com/x?id=1") == "http://a.com/x?id=1&fixed=1"
        assert _mapped(rule, "http://a.com/x") == "http://a.com/x?fixed=1"

    def test_updates_the_host_header_unless_asked_to_preserve_it(self) -> None:
        request = _request("http://a.com/x")
        map_remote(RemoteMap(Location(), Location(host="b.com")), request, target_of(request))
        assert request.headers["Host"] == "b.com"
        request = _request("http://a.com/x")
        preserving = RemoteMap(Location(), Location(host="b.com"), preserve_host=True)
        map_remote(preserving, request, target_of(request))
        assert (request.host, request.headers["Host"]) == ("b.com", "a.com")


class DescribeMapLocal:
    """Comportamento conferido contra o Charles em tests/differential/test_map_local.py."""

    @pytest.fixture
    def site(self, tmp_path: Path) -> Path:
        (tmp_path / "site" / "css").mkdir(parents=True)
        (tmp_path / "site" / "index.html").write_text("inicio")
        (tmp_path / "site" / "css" / "a b.css").write_text("css")
        (tmp_path / "segredo.txt").write_text("fora da pasta")
        (tmp_path / "site" / "atalho").symlink_to(tmp_path / "segredo.txt")
        return tmp_path / "site"

    def _file(self, rule: LocalMap, url: str) -> Path | None:
        return local_file(rule, target_of(_request(url)))

    def test_serves_a_single_file(self, site: Path) -> None:
        rule = LocalMap(Location(path="/app.js"), str(site / "index.html"))
        assert self._file(rule, "http://a.com/app.js") == site / "index.html"
        assert self._file(rule, "http://a.com/outro.js") is None

    def test_serves_files_under_a_directory_decoding_the_path(self, site: Path) -> None:
        rule = LocalMap(Location(path="/static/*"), str(site))
        assert self._file(rule, "http://a.com/static/css/a%20b.css?v=3") == site / "css" / "a b.css"

    def test_keeps_the_subfolder_for_a_file_pattern(self, site: Path) -> None:
        rule = LocalMap(Location(path="/*.css"), str(site))
        assert self._file(rule, "http://a.com/css/a%20b.css") == site / "css" / "a b.css"
        assert self._file(rule, "http://a.com/a%20b.css") is None

    def test_never_answers_for_a_directory(self, site: Path) -> None:
        assert self._file(LocalMap(Location(), str(site)), "http://a.com/") is None
        rule = LocalMap(Location(path="/static/*"), str(site))
        assert self._file(rule, "http://a.com/static/css") is None

    def test_falls_through_when_the_file_does_not_exist(self, site: Path) -> None:
        rule = LocalMap(Location(path="/static/*"), str(site))
        assert self._file(rule, "http://a.com/static/nao-existe.css") is None
        assert self._file(LocalMap(Location(), str(site / "sumiu")), "http://a.com/") is None

    @pytest.mark.parametrize(
        "path",
        [
            "/static/../segredo.txt",
            "/static/%2e%2e/segredo.txt",
            "/static/..%2fsegredo.txt",
            "/static//etc/passwd",
            "/static/css/../index.html",
            "/static/atalho",
        ],
    )
    def test_never_serves_through_dot_dot_or_out_of_the_folder(self, site: Path, path: str) -> None:
        rule = LocalMap(Location(path="/static/*"), str(site))
        assert self._file(rule, f"http://a.com{path}") is None

    def test_matches_the_url_ignoring_case_like_every_location(self, site: Path) -> None:
        rule = LocalMap(Location(path="/STATIC/*"), str(site))
        assert self._file(rule, "http://a.com/static/index.html") == site / "index.html"

    def test_can_find_the_local_file_ignoring_case(self, site: Path) -> None:
        strict = LocalMap(Location(path="/static/*"), str(site))
        assert self._file(strict, "http://a.com/static/CSS/A%20B.css") is None
        relaxed = LocalMap(Location(path="/static/*"), str(site), case_sensitive=False)
        assert self._file(relaxed, "http://a.com/static/CSS/A%20B.css") == site / "css" / "a b.css"


class DescribeMirrorPath:
    @pytest.mark.parametrize(
        ("path", "host"),
        [
            (b"/../../etc/passwd", "exemplo.test"),
            (b"/a/%2e%2e/%2e%2e/%2e%2e/etc/passwd", "exemplo.test"),
            (b"/a%2f..%2f..%2fb", "exemplo.test"),
            (b"/a", "../../fora"),
            (b"/a", ".."),
            (b"/", ""),
        ],
    )
    def test_never_leaves_the_root(self, tmp_path: Path, path: bytes, host: str) -> None:
        request = tutils.treq(path=path)
        request.headers["Host"] = host
        target = mirror_path(tmp_path, request)
        assert target.resolve().is_relative_to(tmp_path.resolve())
        assert target != tmp_path


class DescribeValidation:
    @pytest.mark.parametrize(
        "settings",
        [
            Settings(dns_spoofing=DnsSpoofing(items=(DnsSpoof("a.com", "nao-e-ip"),))),
            Settings(dns_spoofing=DnsSpoofing(items=(DnsSpoof("", "10.0.0.1"),))),
            Settings(map_remote=MapRemote(items=(RemoteMap(Location(), Location(port="x")),))),
            Settings(proxy=Proxy(allowed_clients=("300.1.1.1/8",))),
            Settings(
                rewrite=Rewrite(
                    sets=(RewriteSet(rules=(RewriteRule(match_name="(", match_name_regex=True),)),)
                )
            ),
        ],
    )
    def test_rejects_what_cannot_be_applied(self, settings: Settings) -> None:
        with pytest.raises(ValueError):
            validate(settings)

    def test_accepts_the_defaults(self) -> None:
        assert validate(Settings()) == []


class DescribeAccessControl:
    def _client(self, address: str, tools: Tools) -> connection.Client:
        client = connection.Client(
            peername=(address, 5000), sockname=("0.0.0.0", 8888), timestamp_start=0
        )
        tools.client_connected(client)
        return client

    def test_always_lets_localhost_in(self) -> None:
        tools = Tools()
        for address in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            assert self._client(address, tools).error is None

    def test_refuses_other_machines_unless_listed(self) -> None:
        refused: list[str] = []
        tools = Tools(on_client_refused=refused.append)
        assert self._client("192.168.0.7", tools).error
        assert refused == ["192.168.0.7"]
        tools.apply(Settings(proxy=Proxy(allowed_clients=("192.168.0.0/24", "10.1.2.3"))))
        assert self._client("192.168.0.7", tools).error is None
        assert self._client("10.1.2.3", tools).error is None
        assert self._client("192.168.1.7", tools).error


class DescribeMitmproxyOptions:
    def test_builds_the_proxy_modes(self) -> None:
        proxy = Proxy(
            socks_enabled=True,
            socks_port=1080,
            reverse_proxies=(
                ReverseProxy(listen_port=9000, destination_host="api.com"),
                ReverseProxy(listen_port=9001, destination_host="off.com", enabled=False),
                ReverseProxy("::1", 9002, "v6.com", 80, https=False),
            ),
            port_forwards=(
                PortForward(
                    "udp", listen_port=5353, destination_host="dns.interno", destination_port=53
                ),
                PortForward(
                    "tcp", "0.0.0.0", 7000, 7002, destination_host="db", destination_port=5000
                ),
            ),
            extra_modes=("dns@5354",),
        )
        assert proxy_modes(Settings(proxy=proxy)) == [
            "regular",
            "socks5@1080",
            "reverse:https://api.com:443@9000",
            "reverse:http://v6.com:80@[::1]:9002",
            "reverse:udp://dns.interno:53@5353",
            "reverse:tcp://db:5000@0.0.0.0:7000",
            "reverse:tcp://db:5001@0.0.0.0:7001",
            "reverse:tcp://db:5002@0.0.0.0:7002",
            "dns@5354",
        ]

    def test_refuses_a_port_range_that_is_too_large(self) -> None:
        huge = PortForward(listen_port=1000, end_port=2000, destination_host="h")
        with pytest.raises(ValueError, match="Faixa grande demais"):
            proxy_modes(Settings(proxy=Proxy(port_forwards=(huge,))))

    def test_translates_ssl_locations_into_host_filters(self) -> None:
        def filters(ssl: Ssl) -> tuple[object, object]:
            options = mitmproxy_options(Settings(ssl=ssl))
            return options["ignore_hosts"], options["allow_hosts"]

        assert filters(Ssl()) == ([], [])
        assert filters(Ssl(enabled=False)) == (["."], [])
        exclude = Ssl(exclude=(Location(host="*.banco.com", port="443"),))
        assert filters(exclude) == ([r"^(?:.*\.banco\.com:443)$"], [])
        include = Ssl(include=(Location(host="a.com"),))
        assert filters(include) == ([], [r"^(?:a\.com:.*)$"])
        both = Ssl(include=(Location(host="*.a.com"),), exclude=(Location(host="x.a.com"),))
        assert filters(both) == ([], [r"^(?!(?:x\.a\.com:.*)$)(?:.*\.a\.com:.*)$"])

    def test_streams_large_bodies_past_the_recording_limit(self) -> None:
        assert mitmproxy_options(Settings())["stream_large_bodies"] is None
        limited = Settings(recording=Recording(max_body_megabytes=5))
        assert mitmproxy_options(limited)["stream_large_bodies"] == "5m"


def test_finds_the_process_that_owns_a_local_connection() -> None:
    server = socket.create_server(("127.0.0.1", 0))
    client = socket.create_connection(server.getsockname())
    try:
        found = process_of_local_port(client.getsockname()[1])
        assert found is not None and found.endswith(f"({os.getpid()})")
        assert process_of_local_port(1) is None
    finally:
        client.close()
        server.close()


class DescribeRewriteRedirect:
    @pytest.mark.parametrize(
        ("location", "expected"),
        [
            ("https://api.com/login?x=1#a", "http://localhost:9000/login?x=1#a"),
            ("https://API.com:443/", "http://localhost:9000/"),
            ("http://api.com/", "http://api.com/"),
            ("https://api.com:8443/", "https://api.com:8443/"),
            ("https://outro.com/", "https://outro.com/"),
            ("/relativo", "/relativo"),
        ],
    )
    def test_points_redirects_to_the_destination_back_at_the_proxy(
        self, location: str, expected: str
    ) -> None:
        assert (
            rewrite_redirect(location, "https://api.com:443", "http", "localhost:9000") == expected
        )
