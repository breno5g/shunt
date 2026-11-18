"""Throttle por pacote: as contas, o PacedWriter e o efeito real numa conexão."""

import asyncio
import http.client
import http.server
import random
import threading
import time
from collections.abc import Iterator
from typing import Any, ClassVar

import pytest

from alfandega.core.location import Location
from alfandega.core.settings import NetworkProfile, Settings, Throttle
from alfandega.proxy.throttle import (
    HIGH_WATER_BYTES,
    Pace,
    PacedWriter,
    message_survives,
    transmission_seconds,
)

from .conftest import Proxy

TEN_KIB = 10 * 1024


class DescribeMessageSurvives:
    def test_always_delivers_with_full_reliability_or_nothing_to_send(self) -> None:
        chance = random.Random(1)
        assert all(message_survives(10**6, 100, chance) for _ in range(100))
        assert all(message_survives(0, 0, chance) for _ in range(100))

    def test_never_delivers_with_zero_reliability(self) -> None:
        chance = random.Random(1)
        assert not any(message_survives(1, 0, chance) for _ in range(100))

    @pytest.mark.parametrize(("size", "expected"), [(TEN_KIB, 0.5), (2 * TEN_KIB, 0.25)])
    def test_reliability_is_the_chance_for_a_10_kib_message(
        self, size: int, expected: float
    ) -> None:
        chance = random.Random(7)
        delivered = sum(message_survives(size, 50, chance) for _ in range(4000)) / 4000
        assert abs(delivered - expected) < 0.03


class DescribeTransmissionSeconds:
    def test_divides_the_size_by_the_bandwidth(self) -> None:
        assert transmission_seconds(1000, Pace(kbps=80, mtu=1500), random.Random()) == 0.1

    def test_is_instant_without_a_bandwidth_limit(self) -> None:
        assert transmission_seconds(10**6, Pace(kbps=0, mtu=1500), random.Random()) == 0

    def test_an_unstable_connection_scales_the_bandwidth_by_its_quality(self) -> None:
        unstable = Pace(
            80, 1500, stability_percent=0, quality_min_percent=50, quality_max_percent=50
        )
        assert transmission_seconds(1000, unstable, random.Random()) == pytest.approx(0.2)

    def test_quality_never_reaches_zero(self) -> None:
        dead = Pace(80, 1500, stability_percent=0, quality_min_percent=0, quality_max_percent=0)
        assert transmission_seconds(1000, dead, random.Random()) == pytest.approx(10.0)


class _FakeWriter:
    """O suficiente de um asyncio.StreamWriter para observar o que sai."""

    def __init__(self) -> None:
        self.chunks: list[bytes] = []
        self.events: list[str] = []
        self.closing = False

    def write(self, data: bytes) -> None:
        self.chunks.append(data)

    async def drain(self) -> None:
        pass

    def write_eof(self) -> None:
        self.events.append("eof")

    def close(self) -> None:
        self.closing = True
        self.events.append("close")

    def is_closing(self) -> bool:
        return self.closing

    def get_extra_info(self, name: str) -> str:
        return f"info:{name}"


class _Clock:
    """Relógio de mentira: sleep avança o tempo na hora."""

    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds
        await asyncio.sleep(0)  # devolve a vez, como um sleep de verdade


def _run[T](coroutine_factory: "callable[[], object]", eager: bool = True) -> None:  # type: ignore[valid-type]
    async def main() -> None:
        if eager:  # como o mitmproxy faz
            asyncio.get_running_loop().set_task_factory(asyncio.eager_task_factory)
        await coroutine_factory()  # type: ignore[misc]

    asyncio.run(main())


class DescribePacedWriter:
    PACE: ClassVar[Pace] = Pace(kbps=80, mtu=1000)  # 1000 bytes = 0,1 s

    def _writer(self, pace: Pace | None) -> tuple[PacedWriter, _FakeWriter, _Clock]:
        fake, clock = _FakeWriter(), _Clock()
        paced = PacedWriter(fake, lambda: pace, random.Random(1), clock.sleep, lambda: clock.now)
        return paced, fake, clock

    def test_passes_bytes_straight_through_without_a_pace(self) -> None:
        async def scenario() -> None:
            paced, fake, clock = self._writer(None)
            paced.write(b"x" * 5000)
            await paced.drain()
            assert fake.chunks == [b"x" * 5000] and clock.slept == []

        _run(scenario)

    def test_sends_mtu_sized_packets_at_the_bandwidth(self) -> None:
        async def scenario() -> None:
            paced, fake, clock = self._writer(self.PACE)
            paced.write(b"x" * 2500)
            await paced.drain()
            while paced._sending:
                await asyncio.sleep(0)
            assert [len(chunk) for chunk in fake.chunks] == [1000, 1000, 500]
            assert clock.now == pytest.approx(0.25)

        _run(scenario)

    def test_keeps_sending_data_written_after_a_burst_finished(self) -> None:
        # Regressão: com tarefas ansiosas, o envio terminava dentro do create_task e a
        # segunda escrita ficava presa no buffer para sempre.
        async def scenario() -> None:
            paced, fake, _ = self._writer(Pace(kbps=10**6, mtu=1500))
            paced.write(b"cabecalho")
            paced.write(b"corpo")
            await paced.drain()
            while paced._sending:
                await asyncio.sleep(0)
            assert b"".join(fake.chunks) == b"cabecalhocorpo"

        _run(scenario, eager=True)
        _run(scenario, eager=False)

    def test_drain_holds_the_writer_while_the_buffer_is_above_the_high_water_mark(self) -> None:
        async def scenario() -> None:
            paced, fake, _ = self._writer(self.PACE)
            paced.write(b"x" * (HIGH_WATER_BYTES + 5000))
            await paced.drain()
            assert sum(map(len, fake.chunks)) >= 5000  # só voltou depois de escoar o excesso

        _run(scenario)

    def test_closing_and_eof_wait_for_the_buffer_to_empty(self) -> None:
        async def scenario() -> None:
            paced, fake, _ = self._writer(self.PACE)
            paced.write(b"x" * 3000)
            paced.write_eof()
            paced.close()
            assert paced.is_closing() and fake.events == []
            while paced._sending:
                await asyncio.sleep(0)
            assert sum(map(len, fake.chunks)) == 3000 and fake.events == ["eof", "close"]

        _run(scenario)

    def test_forwards_everything_else_to_the_original_writer(self) -> None:
        paced, _, _ = self._writer(None)
        assert paced.get_extra_info("peername") == "info:peername"

    def test_drops_the_buffer_when_the_connection_breaks(self) -> None:
        class Broken(_FakeWriter):
            def write(self, data: bytes) -> None:
                raise ConnectionResetError("caiu")

        async def scenario() -> None:
            broken, clock = Broken(), _Clock()
            paced = PacedWriter(broken, lambda: self.PACE, random.Random(), clock.sleep, lambda: 0)
            paced.write(b"x" * 3000)
            while paced._sending:
                await asyncio.sleep(0)
            await paced.drain()  # não fica preso
            assert broken.events == ["close"]

        _run(scenario)


# --- ponta a ponta -------------------------------------------------------------


class _Origin(http.server.BaseHTTPRequestHandler):
    upload_done_at: ClassVar[list[float]] = []

    def do_GET(self) -> None:
        size = int(self.path.rsplit("/", 1)[1])
        self.send_response(200)
        self.send_header("Content-Length", str(size))
        self.end_headers()
        self.wfile.write(b"x" * size)

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        self.upload_done_at.append(time.monotonic())
        self.send_response(204)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def big_origin() -> Iterator[str]:
    _Origin.upload_done_at = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"127.0.0.1:{server.server_port}"
    server.shutdown()


def _throttled(**values: Any) -> Settings:
    return Settings(throttle=Throttle(enabled=True, custom=NetworkProfile(**values)))


def _download(proxy: Proxy, url: str) -> tuple[float, float, int]:
    """(segundos até o primeiro KiB do corpo, segundos até o fim, bytes recebidos)."""
    connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=30)
    started = time.monotonic()
    connection.request("GET", url)
    response = connection.getresponse()
    first = response.read(1024)
    first_at = time.monotonic() - started
    rest = response.read()
    return first_at, time.monotonic() - started, len(first) + len(rest)


class DescribeThrottleOnARealConnection:
    def test_the_download_arrives_little_by_little_at_the_bandwidth(
        self, proxy: Proxy, big_origin: str
    ) -> None:
        # 160 kbps = 20 kB/s: 40 kB levam uns 2 s, e o começo chega logo.
        proxy.engine.apply_settings(_throttled(download_kbps=160, mtu_bytes=1500))
        first_at, total, size = _download(proxy, f"http://{big_origin}/40000")
        assert size == 40000
        assert 1.8 <= total <= 3.5
        assert first_at < 0.6

    def test_the_upload_is_paced_too(self, proxy: Proxy, big_origin: str) -> None:
        proxy.engine.apply_settings(_throttled(upload_kbps=160))
        connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=30)
        started = time.monotonic()
        connection.request("POST", f"http://{big_origin}/", body=b"y" * 20000)
        assert connection.getresponse().status == 204
        assert 0.9 <= _Origin.upload_done_at[0] - started <= 2.5

    def test_an_unstable_connection_is_slower(self, proxy: Proxy, big_origin: str) -> None:
        unstable = _throttled(
            download_kbps=320,
            stability_percent=0,
            unstable_quality_min_percent=50,
            unstable_quality_max_percent=50,
        )
        proxy.engine.apply_settings(unstable)
        _, total, _ = _download(proxy, f"http://{big_origin}/20000")
        assert 0.9 <= total <= 2.5  # 20 kB a 40 kB/s × 50% = 1 s

    def test_latency_is_added_once_per_request(self, proxy: Proxy, big_origin: str) -> None:
        proxy.engine.apply_settings(_throttled(latency_ms=400))
        _, total, _ = _download(proxy, f"http://{big_origin}/10")
        assert 0.38 <= total <= 1.2

    def test_does_nothing_while_disabled_or_for_hosts_outside_the_list(
        self, proxy: Proxy, big_origin: str
    ) -> None:
        slow = NetworkProfile(download_kbps=8, latency_ms=500)
        proxy.engine.apply_settings(Settings(throttle=Throttle(enabled=False, custom=slow)))
        assert _download(proxy, f"http://{big_origin}/20000")[1] < 0.4

        elsewhere = Throttle(
            enabled=True, custom=slow, only_selected_hosts=True, hosts=(Location(host="x.com"),)
        )
        proxy.engine.apply_settings(Settings(throttle=elsewhere))
        assert _download(proxy, f"http://{big_origin}/20000")[1] < 0.4

    def test_a_named_profile_is_used_instead_of_the_custom_values(
        self, proxy: Proxy, big_origin: str
    ) -> None:
        saved = NetworkProfile(name="Lento meu", download_kbps=160)
        throttle = Throttle(enabled=True, preset="Lento meu", saved_profiles=(saved,))
        proxy.engine.apply_settings(Settings(throttle=throttle))
        assert 0.8 <= _download(proxy, f"http://{big_origin}/20000")[1] <= 2.5

    def test_unreliable_connections_drop_requests_and_responses(
        self, proxy: Proxy, big_origin: str
    ) -> None:
        proxy.engine.apply_settings(_throttled(reliability_percent=0))
        proxy.get_expecting_drop(f"http://{big_origin}/10")

        class Draws(random.Random):
            """A requisição passa (sorteia 0,0) e a resposta grande cai (sorteia 0,99)."""

            values: ClassVar[list[float]] = [0.0, 0.99]

            def random(self) -> float:
                return self.values.pop(0)

        proxy.engine._tools._chance = Draws()
        proxy.engine.apply_settings(_throttled(reliability_percent=50))
        proxy.get_expecting_drop(f"http://{big_origin}/30000")
