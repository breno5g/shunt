"""Sessões, conexões e a interface web de controle, de ponta a ponta."""

import base64
import http.client
import http.server
import json
import threading
import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import ClassVar
from urllib.parse import urlsplit

import pytest

from alfandega.core.settings import (
    ExternalProxies,
    ExternalProxy,
    Recording,
    RemoteControl,
    Scope,
    Settings,
    View,
    ViewerMapping,
)
from alfandega.core.settings import Proxy as ProxySettings
from alfandega.proxy.engine import Engine
from alfandega.proxy.remote_control import ACTION_HEADER, CONTROL_HOST

from .conftest import Origin, Proxy, paths, wait, wait_paused

CONTROL = f"http://{CONTROL_HOST}"
ENABLED = Settings(remote_control=RemoteControl(enabled=True))


class DescribeSessions:
    def test_new_flows_go_to_the_active_session(self, proxy: Proxy, origin: str) -> None:
        proxy.get(f"{origin}/a")
        proxy.engine.active_session = 2
        proxy.get(f"{origin}/b")
        assert {row.path: row.session for row in proxy.latest().values()} == {"/a": 1, "/b": 2}

    def test_clear_and_save_can_target_one_session(
        self, proxy: Proxy, origin: str, tmp_path: Path
    ) -> None:
        proxy.get(f"{origin}/a")
        proxy.engine.active_session = 2
        proxy.get(f"{origin}/b")
        first = next(row.id for row in proxy.rows if row.path == "/a")

        assert proxy.engine.save_session(tmp_path / "s2.har", session=2) == 1
        assert proxy.engine.clear(session=2) == set()
        assert proxy.removed[-1] == {row.id for row in proxy.rows if row.path == "/b"}
        assert proxy.engine.detail(first).request  # a outra sessão continua lá

    def test_a_file_is_opened_into_the_requested_session(
        self, proxy: Proxy, origin: str, tmp_path: Path
    ) -> None:
        proxy.get(f"{origin}/a")
        proxy.engine.save_session(tmp_path / "s.flows")
        proxy.rows.clear()
        assert proxy.engine.load_session(tmp_path / "s.flows", session=7) == 1
        assert [row.session for row in proxy.rows] == [7]

    def test_flows_are_copied_to_another_session_with_new_ids(
        self, proxy: Proxy, origin: str
    ) -> None:
        proxy.get(f"{origin}/a")
        original = proxy.rows[-1]
        assert proxy.engine.copy_to_session({original.id}, 3) == 1
        copy = proxy.rows[-1]
        assert (copy.session, copy.path, copy.status) == (3, "/a", "200")
        assert copy.id != original.id
        proxy.engine.clear(session=3)
        assert proxy.engine.detail(original.id).response

    def test_replay_results_can_go_to_another_session(self, proxy: Proxy, origin: str) -> None:
        proxy.get(f"{origin}/a")
        first = proxy.rows[-1]
        proxy.engine.replay(first.id, proxy.engine.detail(first.id).request, 2, session=9)
        wait(lambda: len(paths()) == 3)
        wait(lambda: sum(row.session == 9 and row.status == "200" for row in proxy.rows) >= 2)

    def test_the_flow_limit_applies_per_session(self, proxy: Proxy, origin: str) -> None:
        proxy.engine.apply_settings(Settings(recording=Recording(max_flows=1)))
        proxy.get(f"{origin}/a")
        proxy.engine.active_session = 2
        proxy.get(f"{origin}/b")
        assert proxy.removed == []
        proxy.get(f"{origin}/c")
        assert proxy.removed == [{row.id for row in proxy.rows if row.path == "/b"}]


class DescribeRepeatWithDelay:
    def test_spaces_the_copies_by_the_requested_interval(self, proxy: Proxy, origin: str) -> None:
        proxy.get(f"{origin}/a")
        first = proxy.rows[-1]
        started = time.monotonic()
        proxy.engine.replay(first.id, proxy.engine.detail(first.id).request, 3, delay_ms=200)
        wait(lambda: len(paths()) == 2)
        assert time.monotonic() - started < 0.35  # a primeira cópia sai na hora
        wait(lambda: len(paths()) == 4)
        assert time.monotonic() - started >= 0.4


class DescribeRowExtras:
    def test_rows_carry_the_requested_header_columns(self, proxy: Proxy, origin: str) -> None:
        view = View(header_columns=("User-Agent", "ETag", "X-Ausente"))
        proxy.engine.apply_settings(Settings(view=view))
        proxy.fetch(f"{origin}/a", {"User-Agent": "teste/1"})
        assert proxy.rows[-1].extra == ("teste/1", '"v1"', "")


class DescribeViewerMappings:
    def test_auto_uses_the_format_mapped_to_the_content_type(
        self, proxy: Proxy, origin: str
    ) -> None:
        proxy.get(f"{origin}/a")
        row = proxy.rows[-1]
        assert '"ok": true' in proxy.engine.detail(row.id).pretty
        mappings = (
            ViewerMapping("application/x-inexistente", "raw"),
            ViewerMapping("application/*", "formato que não existe"),
            ViewerMapping("application/*", "hex dump"),
        )
        proxy.engine.apply_settings(Settings(view=View(viewer_mappings=mappings)))
        assert "7b 22 6f 6b" in proxy.engine.detail(row.id).pretty
        assert '"ok": true' in proxy.engine.detail(row.id, view="json").pretty


class _SlowOrigin(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        time.sleep(3)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def slow_origin() -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SlowOrigin)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


class DescribeConnections:
    def test_lists_and_terminates_a_request_in_progress(
        self, proxy: Proxy, slow_origin: str
    ) -> None:
        client = threading.Thread(target=proxy.get_expecting_drop, args=(f"{slow_origin}/lenta",))
        started = time.monotonic()
        client.start()
        row = wait(lambda: proxy.rows[-1] if proxy.rows else None)
        connections = wait(proxy.engine.active_connections)
        assert slow_origin.removeprefix("http://") in connections[0]

        proxy.engine.terminate(row.id)
        client.join(timeout=2)
        assert not client.is_alive() and time.monotonic() - started < 2.5
        wait(lambda: proxy.rows[-1].status == "erro")

    def test_refuses_to_terminate_a_finished_request(self, proxy: Proxy, origin: str) -> None:
        proxy.get(f"{origin}/a")
        wait(lambda: not proxy.engine.active_connections())
        with pytest.raises(ValueError, match="já foi encerrada"):
            proxy.engine.terminate(proxy.rows[-1].id)

    def test_terminating_a_paused_request_releases_it(self, proxy: Proxy, origin: str) -> None:
        proxy.engine.set_breakpoint("~q")
        client = threading.Thread(target=proxy.get_expecting_drop, args=(f"{origin}/a",))
        client.start()
        proxy.engine.terminate(wait_paused(proxy).id)
        client.join(timeout=2)
        assert not client.is_alive() and paths() == []


def _wait_for_new_port(proxy: Proxy) -> int:
    """Trocar de modo reabre o servidor; com porta 0 ele volta em outra porta."""
    return wait(lambda: (port := proxy.engine.listen_port()) not in (None, proxy.port) and port)


class _UpstreamProxy(http.server.BaseHTTPRequestHandler):
    """Proxy HTTP mínimo. Não dá para usar outro Engine: o mitmproxy guarda o
    master num global, e dois no mesmo processo se confundem."""

    forwarded: ClassVar[list[str]] = []

    def do_GET(self) -> None:
        target = urlsplit(self.path)
        self.forwarded.append(target.path)
        upstream = http.client.HTTPConnection(target.netloc, timeout=10)
        upstream.request("GET", target.path, headers={"Host": target.netloc})
        reply = upstream.getresponse()
        body = reply.read()
        self.send_response(reply.status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class DescribeExternalProxy:
    def test_routes_through_the_upstream_except_for_bypassed_hosts(
        self, proxy: Proxy, origin: str
    ) -> None:
        _UpstreamProxy.forwarded = []
        upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamProxy)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        try:
            through = ExternalProxies(http=ExternalProxy("127.0.0.1", upstream.server_port))
            proxy.engine.apply_settings(Settings(proxy=ProxySettings(external=through)))
            proxy.port = _wait_for_new_port(proxy)
            assert proxy.get(f"{origin}/pelo-externo") == b'{"ok":true}'
            assert _UpstreamProxy.forwarded == ["/pelo-externo"]

            bypassing = ProxySettings(external=replace(through, bypass=("127.0.0.*",)))
            proxy.engine.apply_settings(Settings(proxy=bypassing))
            assert proxy.get(f"{origin}/direto") == b'{"ok":true}'
            assert _UpstreamProxy.forwarded == ["/pelo-externo"]
            assert paths() == ["/pelo-externo", "/direto"]
        finally:
            upstream.shutdown()


class _Remote:
    """Cliente da interface web, falando com ela através do proxy."""

    def __init__(self, proxy: Proxy) -> None:
        self.proxy = proxy

    def call(
        self, method: str, path: str, headers: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.proxy.port, timeout=10)
        connection.request(method, f"{CONTROL}{path}", headers=headers or {})
        response = connection.getresponse()
        return (
            response.status,
            {name.lower(): value for name, value in response.getheaders()},
            response.read(),
        )

    def act(self, path: str) -> int:
        return self.call("POST", path, {ACTION_HEADER: "1"})[0]

    def status(self) -> dict[str, object]:
        return json.loads(self.call("GET", "/status")[2])


class DescribeRemoteControl:
    def test_is_off_by_default(self, proxy: Proxy) -> None:
        status, _, body = _Remote(proxy).call("GET", "/")
        assert status == 403 and "desligada" in body.decode()

    def test_reports_status_and_serves_the_page(self, proxy: Proxy) -> None:
        proxy.engine.apply_settings(ENABLED)
        remote = _Remote(proxy)
        assert remote.status() == {
            "recording": True,
            "tools": {
                **{name: False for name in ("block-list", "allow-list", "no-caching")},
                **{name: False for name in ("block-cookies", "mirror", "client-process")},
                **{name: True for name in ("breakpoints", "map-remote", "map-local", "rewrite")},
                "dns-spoofing": True,
                "throttle": False,
            },
        }
        status, headers, body = remote.call("GET", "/")
        assert status == 200 and headers["content-type"].startswith("text/html")
        assert "Gravação" in body.decode()

    def test_control_traffic_is_never_recorded(self, proxy: Proxy) -> None:
        proxy.engine.apply_settings(ENABLED)
        _Remote(proxy).status()
        assert proxy.rows == []

    def test_toggles_recording_and_tools_and_notifies(self, origin: str) -> None:
        changes: list[Settings] = []
        recording: list[bool] = []
        proxy = Proxy.__new__(Proxy)
        proxy.rows, proxy.tls_failures, proxy.removed = [], [], []
        proxy.engine = Engine(
            proxy.rows.append,
            port=0,
            on_settings_changed=changes.append,
            on_recording_changed=recording.append,
        )
        proxy.engine.start()
        proxy.port = wait(proxy.engine.listen_port)
        try:
            proxy.engine.apply_settings(ENABLED)
            remote = _Remote(proxy)
            assert remote.act("/recording/stop") == 200
            proxy.get(f"{origin}/a")
            assert proxy.rows == [] and recording == [False]
            assert remote.act("/recording/start") == 200

            assert remote.act("/tools/block-cookies/enable") == 200
            assert remote.act("/throttling/activate") == 200
            assert changes[-1].block_cookies == Scope(enabled=True)
            assert changes[-1].throttle.enabled
            proxy.fetch(f"{origin}/b", {"Cookie": "a=1"})
            assert "cookie" not in Origin.received[-1].headers
            assert remote.act("/tools/inexistente/enable") == 400
        finally:
            proxy.engine.stop()

    def test_clears_and_exports_the_session(self, proxy: Proxy, origin: str) -> None:
        proxy.engine.apply_settings(ENABLED)
        remote = _Remote(proxy)
        proxy.get(f"{origin}/a")
        status, headers, body = remote.call("GET", "/session/export.har")
        assert status == 200 and "sessao.har" in headers["content-disposition"]
        assert f"{origin}/a" in body.decode()
        assert f"{origin}/a".encode() in remote.call("GET", "/session/export.csv")[2]
        assert remote.act("/session/clear") == 200
        assert proxy.removed == [{proxy.rows[0].id}]

    def test_switches_the_throttling_profile(self, proxy: Proxy) -> None:
        changes: list[Settings] = []
        proxy.engine._on_settings_changed = changes.append
        proxy.engine.apply_settings(ENABLED)
        remote = _Remote(proxy)
        assert remote.act("/throttling/activate?preset=3G") == 200
        assert (changes[-1].throttle.enabled, changes[-1].throttle.preset) == (True, "3G")
        assert remote.act("/throttling/deactivate") == 200
        assert (changes[-1].throttle.enabled, changes[-1].throttle.preset) == (False, "3G")
        assert remote.act("/throttling/activate?preset=Inexistente") == 400

    def test_requests_quit(self) -> None:
        quits: list[bool] = []
        engine = Engine(lambda row: None, port=0, on_quit=lambda: quits.append(True))
        engine.start()
        proxy = Proxy.__new__(Proxy)
        proxy.port = wait(engine.listen_port)
        try:
            engine.apply_settings(ENABLED)
            assert _Remote(proxy).act("/quit") == 200
            assert quits == [True]
        finally:
            engine.stop()

    def test_refuses_actions_a_web_page_could_trigger(self, proxy: Proxy) -> None:
        proxy.engine.apply_settings(ENABLED)
        remote = _Remote(proxy)
        assert remote.call("GET", "/recording/stop")[0] == 404
        assert remote.call("POST", "/recording/stop")[0] == 403  # sem o cabeçalho exigido
        assert remote.status()["recording"] is True

    def test_asks_for_the_password_when_one_is_set(self, proxy: Proxy) -> None:
        protected = RemoteControl(enabled=True, username="ana", password="s3nha")
        proxy.engine.apply_settings(Settings(remote_control=protected))
        remote = _Remote(proxy)
        status, headers, _ = remote.call("GET", "/status")
        assert status == 401 and headers["www-authenticate"].startswith("Basic")
        wrong = base64.b64encode(b"ana:errada").decode()
        assert remote.call("GET", "/status", {"Authorization": f"Basic {wrong}"})[0] == 401
        right = base64.b64encode(b"ana:s3nha").decode()
        assert remote.call("GET", "/status", {"Authorization": f"Basic {right}"})[0] == 200
