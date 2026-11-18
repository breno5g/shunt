"""Apoio aos testes ponta a ponta: cliente HTTP -> proxy (motor) -> servidor local."""

import http.client
import http.server
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import ClassVar

import pytest

from alfandega.proxy.engine import Engine, FlowRow


@dataclass
class Received:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes


class Origin(http.server.BaseHTTPRequestHandler):
    received: ClassVar[list[Received]] = []

    def _handle(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        headers = {name.lower(): value for name, value in self.headers.items()}
        self.received.append(Received(self.command, self.path, headers, body))
        reply = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.send_header("ETag", '"v1"')
        self.send_header("Set-Cookie", "sessao=1")
        self.end_headers()
        self.wfile.write(reply)

    do_GET = do_POST = _handle

    def log_message(self, format: str, *args: object) -> None:
        pass


def paths() -> list[str]:
    return [request.path for request in Origin.received]


def wait[T](probe: Callable[[], T | None], timeout: float = 5) -> T:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if value := probe():
            return value
        time.sleep(0.02)
    raise AssertionError("tempo esgotado")


@pytest.fixture
def origin() -> Iterator[str]:
    Origin.received = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


class Proxy:
    def __init__(self) -> None:
        self.rows: list[FlowRow] = []
        self.tls_failures: list[str] = []
        self.removed: list[set[str]] = []
        self.engine = Engine(
            self.rows.append,
            port=0,
            on_tls_failed=self.tls_failures.append,
            on_removed=self.removed.append,
        )
        self.engine.start()
        self.port = wait(self.engine.listen_port)

    def fetch(
        self, url: str, headers: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str], bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("GET", url, headers=headers or {})
        response = connection.getresponse()
        return (
            response.status,
            {name.lower(): value for name, value in response.getheaders()},
            response.read(),
        )

    def get(self, url: str) -> bytes:
        return self.fetch(url)[2]

    def get_expecting_drop(self, url: str) -> None:
        with pytest.raises(http.client.RemoteDisconnected):
            self.get(url)

    def latest(self) -> dict[str, FlowRow]:
        return {row.id: row for row in self.rows}


@pytest.fixture
def proxy() -> Iterator[Proxy]:
    proxy = Proxy()
    yield proxy
    proxy.engine.stop()


def wait_paused(proxy: Proxy) -> FlowRow:
    return wait(lambda: next((r for r in proxy.rows if r.intercepted), None))
