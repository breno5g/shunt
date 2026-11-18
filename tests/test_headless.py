import contextlib
import http.client
import json
import socket
import threading
from pathlib import Path

import pytest

from alfandega import headless
from alfandega.core import paths
from alfandega.core import settings as settings_store
from alfandega.core.settings import RemoteControl, Settings
from alfandega.proxy.remote_control import ACTION_HEADER, CONTROL_HOST


def _free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as server:
        return server.getsockname()[1]


def _control(port: int, method: str, path: str) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    connection.request(method, f"http://{CONTROL_HOST}{path}", headers={ACTION_HEADER: "1"})
    response = connection.getresponse()
    return response.status, response.read()


class DescribeHeadlessMode:
    @pytest.fixture(autouse=True)
    def isolated_home(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))

    def test_runs_until_told_to_quit_and_saves_changes_made_remotely(self) -> None:
        settings_store.save(
            paths.config_file(), Settings(remote_control=RemoteControl(enabled=True))
        )
        port = _free_port()
        result: list[int] = []
        runner = threading.Thread(target=lambda: result.append(headless.run("127.0.0.1", port)))
        runner.start()
        try:
            status, body = 0, b""
            for _ in range(100):  # espera o proxy subir e aplicar a configuração
                with contextlib.suppress(OSError):
                    status, body = _control(port, "GET", "/status")
                if status == 200:
                    break
                threading.Event().wait(0.05)
            assert status == 200 and json.loads(body)["recording"] is True
            assert _control(port, "POST", "/tools/no-caching/enable")[0] == 200
            assert settings_store.load(paths.config_file()).no_caching.enabled
        finally:
            _control(port, "POST", "/quit")
            runner.join(timeout=10)
        assert result == [0] and paths.log_file().is_file()

    def test_exits_with_an_error_when_the_port_is_taken(self) -> None:
        with socket.create_server(("127.0.0.1", 0)) as busy:
            assert headless.run("127.0.0.1", busy.getsockname()[1]) == 1
