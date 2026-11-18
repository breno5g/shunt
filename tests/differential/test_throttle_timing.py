"""Throttle: o mesmo perfil de rede deixa os dois proxies igualmente lentos.

Compara tempos, então a tolerância é larga; o que se verifica é a unidade (kbps), a
utilização, a latência e a instabilidade, não os milissegundos.
"""

import http.client
import http.server
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from alfandega.core.settings import NetworkProfile, Settings, Throttle

from ..proxy.conftest import Proxy
from .harness import Charles, Lab, requires_charles

pytestmark = [pytest.mark.charles, requires_charles]


class _Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        size = int(self.path.rsplit("/", 1)[1])
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        self.wfile.write(b"x" * size)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture(scope="module")
def origin() -> Iterator[str]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{server.server_port}"
    server.shutdown()


def _seconds(port: int, url: str) -> float:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    started = time.monotonic()
    connection.request("GET", url)
    body = connection.getresponse().read()
    assert body
    return time.monotonic() - started


PROFILES = {
    "banda": NetworkProfile(download_kbps=160, upload_kbps=160),
    "utilizacao": NetworkProfile(download_kbps=320, utilisation_down_percent=50),
    "latencia": NetworkProfile(latency_ms=800),
}


@pytest.fixture(scope="module")
def timings(lab: Lab, origin: str, tmp_path_factory: pytest.TempPathFactory) -> dict:
    """Tempo de cada perfil nos dois proxies (uma subida de Charles por perfil)."""
    results: dict[str, tuple[float, float]] = {}
    for name, profile in PROFILES.items():
        settings = Settings(throttle=Throttle(enabled=True, custom=profile))
        size = 20 if name == "latencia" else 30000
        url = f"http://{origin}/{size}"
        alfandega = Proxy()
        try:
            alfandega.engine.apply_settings(settings)
            ours = _seconds(alfandega.port, url)
        finally:
            alfandega.engine.stop()
        workdir: Path = tmp_path_factory.mktemp(f"throttle-{name}")
        charles = Charles(lab.binary, lab.base_config, workdir, settings)
        try:
            theirs = _seconds(charles.port, url)
        finally:
            charles.stop()
        results[name] = (ours, theirs)
    return results


class DescribeThrottleTiming:
    @pytest.mark.parametrize("profile", list(PROFILES))
    def test_takes_about_as_long_as_charles(self, timings: dict, profile: str) -> None:
        ours, theirs = timings[profile]
        assert theirs * 0.6 <= ours <= theirs * 1.6, (ours, theirs)
