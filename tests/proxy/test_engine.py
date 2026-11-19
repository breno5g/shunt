"""Ponta a ponta do motor: captura, breakpoints, reenvio, filtro e sessão."""

import logging
import socket
import ssl
import threading
from pathlib import Path

import pytest

from alfandega.core.location import location_of_url
from alfandega.core.settings import Breakpoint, Breakpoints, Settings
from alfandega.proxy.engine import Engine

from .conftest import Origin, Proxy, paths, wait, wait_paused


class DescribeStartup:
    def test_reports_a_port_that_is_already_in_use(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as busy:
            engine = Engine(lambda row: None, port=busy.getsockname()[1])
            with pytest.raises(RuntimeError, match="já está em uso"):
                engine.start()

    def test_survives_errors_logged_by_others_during_startup(self, origin: str) -> None:
        engine = Engine(lambda row: None, port=0)
        logging.getLogger("outra.parte").error("erro que não é do proxy")
        engine.start()
        logging.getLogger("outra.parte").error("outro erro, logo depois de subir")
        try:
            assert wait(engine.listen_port)
        finally:
            engine.stop()


class DescribeCaptureAndBreakpoints:
    def test_records_a_flow(self, proxy: Proxy, origin: str) -> None:
        assert proxy.get(f"{origin}/a") == b'{"ok":true}'
        row = proxy.rows[-1]
        assert (row.method, row.path, row.status, row.size) == ("GET", "/a", "200", 11)
        assert row.host == origin
        detail = proxy.engine.detail(row.id)
        assert detail.request.startswith(f"GET {origin}/a HTTP/1.1\n")
        assert detail.response.startswith("HTTP/1.0 200 OK\n")
        assert '"ok": true' in detail.pretty
        assert f"{origin}/a" in detail.overview and "200 OK" in detail.overview
        assert detail.websocket == ""

    def test_detail_can_show_another_view_and_the_request_side(
        self, proxy: Proxy, origin: str
    ) -> None:
        proxy.get(f"{origin}/a")
        row = proxy.rows[-1]
        assert "7b 22 6f 6b" in proxy.engine.detail(row.id, view="hex dump").pretty
        assert '"ok"' not in proxy.engine.detail(row.id, pretty_of="request").pretty
        assert proxy.engine.body(row.id, "response") == b'{"ok":true}'
        assert proxy.engine.curl(row.id).startswith("curl ")

    def test_marks_the_rows_a_breakpoint_would_pause(self, proxy: Proxy, origin: str) -> None:
        proxy.get(f"{origin}/a")
        proxy.get(f"{origin}/b")
        assert not any(row.breakpoint for row in proxy.latest().values())
        here = Breakpoint(location_of_url(f"{origin}/a"))
        proxy.engine.apply_settings(Settings(breakpoints=Breakpoints(items=(here,))))
        marked = {row.path: row.breakpoint for row in proxy.latest().values()}
        assert marked == {"/a": True, "/b": False}  # reemitidas ao mudar as regras
        proxy.engine.apply_settings(Settings())
        proxy.engine.set_breakpoint("~u /b")
        marked = {row.path: row.breakpoint for row in proxy.latest().values()}
        assert marked == {"/a": False, "/b": True}  # e ao mudar o filtro

    def test_not_recording_hides_flows_but_still_proxies(self, proxy: Proxy, origin: str) -> None:
        proxy.engine.recording = False
        assert proxy.get(f"{origin}/a") == b'{"ok":true}'
        assert proxy.rows == []

    def test_breakpoint_pauses_and_sends_the_edited_request(
        self, proxy: Proxy, origin: str
    ) -> None:
        proxy.engine.set_breakpoint("~q")
        client = threading.Thread(target=proxy.get, args=(f"{origin}/original",))
        client.start()
        paused = wait_paused(proxy)
        assert paths() == []

        edited = proxy.engine.detail(paused.id).request.replace("/original", "/editado")
        with pytest.raises(ValueError):
            proxy.engine.resume(paused.id, "lixo", "")
        proxy.engine.resume(paused.id, edited, "")
        client.join(timeout=5)

        assert paths() == ["/editado"]
        assert proxy.rows[-1].status == "200" and not proxy.rows[-1].intercepted

    def test_breakpoint_on_response_changes_what_the_client_gets(
        self, proxy: Proxy, origin: str
    ) -> None:
        proxy.engine.set_breakpoint("~s")
        received: list[bytes] = []
        client = threading.Thread(target=lambda: received.append(proxy.get(f"{origin}/a")))
        client.start()
        paused = wait_paused(proxy)
        edited = proxy.engine.detail(paused.id).response.replace("true", "false")
        proxy.engine.resume(paused.id, "", edited)
        client.join(timeout=5)
        assert received == [b'{"ok":false}']

    def test_kill_drops_a_paused_flow(self, proxy: Proxy, origin: str) -> None:
        proxy.engine.set_breakpoint("~q")
        client = threading.Thread(target=proxy.get_expecting_drop, args=(f"{origin}/a",))
        client.start()
        proxy.engine.kill(wait_paused(proxy).id)
        client.join(timeout=2)
        assert not client.is_alive()
        assert paths() == []
        assert proxy.rows[-1].status == "erro"

    def test_replay_sends_edited_copies_as_new_flows(self, proxy: Proxy, origin: str) -> None:
        proxy.get(f"{origin}/x")
        first = proxy.rows[-1]
        edited = proxy.engine.detail(first.id).request.replace("/x", "/y")
        proxy.engine.replay(first.id, edited, count=3)
        wait(lambda: paths() == ["/x", "/y", "/y", "/y"])
        replayed = {row.id for row in proxy.rows if row.path == "/y"}
        assert len(replayed) == 3 and first.id not in replayed

    def test_compose_sends_a_request_from_scratch(self, proxy: Proxy, origin: str) -> None:
        proxy.engine.compose(f"POST {origin}/novo HTTP/1.1\nX-Teste: 1\n\ncorpo")
        request = wait(lambda: Origin.received[0] if Origin.received else None)
        assert (request.method, request.path, request.body) == ("POST", "/novo", b"corpo")
        assert request.headers["x-teste"] == "1"
        assert request.headers["host"] == origin.removeprefix("http://")
        with pytest.raises(ValueError):
            proxy.engine.compose("isso não é uma requisição")

    def test_invalid_breakpoint_is_rejected(self, proxy: Proxy) -> None:
        with pytest.raises(ValueError):
            proxy.engine.set_breakpoint("~naoexiste")

    def test_clear_keeps_only_paused_flows(self, proxy: Proxy, origin: str) -> None:
        proxy.get(f"{origin}/a")
        proxy.engine.set_breakpoint("~q")
        client = threading.Thread(target=proxy.get_expecting_drop, args=(f"{origin}/b",))
        client.start()
        paused = wait_paused(proxy)
        assert proxy.engine.clear() == {paused.id}
        proxy.engine.kill(paused.id)
        client.join(timeout=5)

    def test_client_that_distrusts_the_ca_is_reported(self, proxy: Proxy) -> None:
        # Gera o certificado só pelo SNI, sem depender de um servidor TLS de verdade.
        options = proxy.engine._master.options
        proxy.engine._call(lambda: options.update(connection_strategy="lazy", upstream_cert=False))
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as raw:
            raw.sendall(b"CONNECT exemplo.test:443 HTTP/1.1\r\nHost: exemplo.test:443\r\n\r\n")
            assert raw.recv(4096).startswith(b"HTTP/1.1 200")
            no_trusted_cas = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            with pytest.raises(ssl.SSLCertVerificationError):
                no_trusted_cas.wrap_socket(raw, server_hostname="exemplo.test")
        assert wait(lambda: proxy.tls_failures) == ["exemplo.test"]
        assert proxy.rows == []


class DescribeViewFilterAndSession:
    def test_view_filter_marks_matching_rows(self, proxy: Proxy, origin: str) -> None:
        proxy.get(f"{origin}/a")
        proxy.get(f"{origin}/b")
        proxy.engine.set_view_filter("~u /b$")
        assert {row.path: row.matches for row in proxy.latest().values()} == {
            "/a": False,
            "/b": True,
        }
        proxy.engine.set_view_filter("~bs ok")  # busca no corpo da resposta
        assert all(row.matches for row in proxy.latest().values())
        proxy.engine.set_view_filter("")
        assert all(row.matches for row in proxy.latest().values())
        with pytest.raises(ValueError):
            proxy.engine.set_view_filter("~naoexiste")

    @pytest.mark.parametrize("name", ["sessao.flows", "sessao.har"])
    def test_session_survives_save_clear_and_load(
        self, proxy: Proxy, origin: str, tmp_path: Path, name: str
    ) -> None:
        proxy.get(f"{origin}/a")
        proxy.get(f"{origin}/b")
        assert proxy.engine.save_session(tmp_path / name) == 2
        assert proxy.engine.clear() == set()
        proxy.rows.clear()

        assert proxy.engine.load_session(tmp_path / name) == 2
        assert sorted(row.path for row in proxy.rows) == ["/a", "/b"]
        assert all(row.status == "200" for row in proxy.rows)
        assert '"ok"' in proxy.engine.detail(proxy.rows[0].id).response

    def test_unreadable_session_is_rejected(self, proxy: Proxy, tmp_path: Path) -> None:
        (tmp_path / "lixo.flows").write_bytes(b"isso nao e uma sessao")
        with pytest.raises(ValueError):
            proxy.engine.load_session(tmp_path / "lixo.flows")


class DescribeOtherSessionFormats:
    DATA = Path(__file__).parent.parent / "data" / "charles"

    @pytest.mark.parametrize("name", ["rico.chlsj", "rico.xml", "rico.trace"])
    def test_opens_sessions_saved_by_charles(self, proxy: Proxy, name: str) -> None:
        loaded = proxy.engine.load_session(self.DATA / name)
        assert loaded == len(proxy.rows) > 0
        assert proxy.engine.detail(proxy.rows[0].id).request.split()[0] in ("GET", "POST")

    def test_saves_a_csv_summary(self, proxy: Proxy, origin: str, tmp_path: Path) -> None:
        proxy.get(f"{origin}/a")
        assert proxy.engine.save_session(tmp_path / "resumo.csv") == 1
        assert f"{origin}/a" in (tmp_path / "resumo.csv").read_text()


class DescribeRemovalOfFlowsInProgress:
    def test_a_cleared_flow_does_not_come_back_when_its_response_arrives(
        self, proxy: Proxy, origin: str
    ) -> None:
        proxy.engine.set_breakpoint("~s")
        client = threading.Thread(target=proxy.get, args=(f"{origin}/a",))
        client.start()
        paused = wait_paused(proxy)
        proxy.engine.remove({paused.id})
        rows_before = len(proxy.rows)
        client.join(timeout=5)

        proxy.engine.set_breakpoint("")
        proxy.get(f"{origin}/b")
        assert {row.path for row in proxy.rows[rows_before:]} == {"/b"}
        assert proxy.engine.clear() == set()
        assert proxy.removed[0] == {paused.id} and paused.id not in proxy.removed[1]


class DescribePacketCaptures:
    def test_opens_a_capture_as_a_session(self, proxy: Proxy, tmp_path: Path) -> None:
        from .test_pcap_io import capture, simple

        loaded = proxy.engine.load_session(capture(tmp_path, simple()), session=4)
        assert loaded == 1
        row = proxy.rows[-1]
        assert (row.method, row.path, row.status, row.session) == ("GET", "/a?x=1", "200", 4)
        assert proxy.engine.detail(row.id).response.endswith("hello")

    def test_rejects_a_file_that_is_not_a_capture(self, proxy: Proxy, tmp_path: Path) -> None:
        (tmp_path / "lixo.pcap").write_bytes(b"isto nao e uma captura")
        with pytest.raises(ValueError):
            proxy.engine.load_session(tmp_path / "lixo.pcap")


class DescribeSavingInCharlesFormats:
    @pytest.mark.parametrize("name", ["sessao.chlsj", "sessao.chlsx", "sessao.xml", "sessao.trace"])
    def test_saves_and_reopens_the_session(
        self, proxy: Proxy, origin: str, tmp_path: Path, name: str
    ) -> None:
        proxy.get(f"{origin}/a")
        proxy.get(f"{origin}/b")
        assert proxy.engine.save_session(tmp_path / name) == 2
        proxy.engine.clear()
        proxy.rows.clear()
        assert proxy.engine.load_session(tmp_path / name) == 2
        assert sorted((row.path, row.status) for row in proxy.rows) == [
            ("/a", "200"),
            ("/b", "200"),
        ]

    def test_explains_how_to_get_a_chls_without_charles(
        self, proxy: Proxy, origin: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("CHARLES_BIN", raising=False)
        monkeypatch.setenv("PATH", str(tmp_path))  # nenhum "charles" no PATH
        proxy.get(f"{origin}/a")
        with pytest.raises(ValueError, match=r"\.chlsj"):
            proxy.engine.save_session(tmp_path / "sessao.chls")
        assert not (tmp_path / "sessao.chls").exists()
