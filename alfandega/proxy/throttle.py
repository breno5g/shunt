"""Throttle no nível dos bytes: banda, MTU, estabilidade e confiabilidade.

Segue a ajuda do Charles: a banda é dividida em pacotes do tamanho do MTU; numa conexão
instável cada pacote sai com a qualidade sorteada na faixa configurada; a confiabilidade é
a chance de uma mensagem de 10 KiB chegar (20 KiB: o quadrado dela). A latência, aplicada
uma vez por requisição, fica com quem chama (tools.py).
"""

from __future__ import annotations

import asyncio
import logging
import random
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

log = logging.getLogger(__name__)

RELIABILITY_REFERENCE_BYTES = 10 * 1024
HIGH_WATER_BYTES = 64 * 1024
"""Acima disto no buffer, drain() espera: é a contrapressão que segura o outro lado."""
MIN_QUALITY = 0.01
_SLEEP_GRANULARITY = 0.002


@dataclass(frozen=True)
class Pace:
    """O ritmo de um sentido da conexão."""

    kbps: float
    """Banda já com a utilização aplicada; 0 = sem limite."""
    mtu: int
    stability_percent: int = 100
    quality_min_percent: int = 100
    quality_max_percent: int = 100


def message_survives(size: int, reliability_percent: int, chance: random.Random) -> bool:
    """Sorteia se uma mensagem de `size` bytes chega inteira."""
    if reliability_percent >= 100 or size <= 0:
        return True
    probability = (max(reliability_percent, 0) / 100) ** (size / RELIABILITY_REFERENCE_BYTES)
    return chance.random() < probability


def transmission_seconds(size: int, pace: Pace, chance: random.Random) -> float:
    """Tempo para um pacote de `size` bytes atravessar a conexão neste instante."""
    if pace.kbps <= 0:
        return 0.0
    quality = 1.0
    if chance.uniform(0, 100) >= pace.stability_percent:
        low, high = sorted((pace.quality_min_percent, pace.quality_max_percent))
        quality = max(chance.uniform(low, high) / 100, MIN_QUALITY)
    return size * 8 / (pace.kbps * 1000 * quality)


class PacedWriter:
    """Envolve o StreamWriter de uma conexão do mitmproxy e entrega os bytes no ritmo da rede.

    `pace` é consultado a cada pacote: devolve None quando aquela conexão não deve ser
    limitada (o Throttle desligado, ou o host fora da lista), e os bytes passam direto.
    Fechar ou encerrar a escrita espera o buffer esvaziar, para não cortar o que falta.
    """

    def __init__(
        self,
        writer: Any,
        pace: Callable[[], Pace | None],
        chance: random.Random,
        sleep: Callable[[float], Any] = asyncio.sleep,
        clock: Callable[[], float] = lambda: asyncio.get_running_loop().time(),
    ) -> None:
        self._writer = writer
        self._pace = pace
        self._chance = chance
        self._sleep = sleep
        self._clock = clock
        self._buffer = bytearray()
        self._task: asyncio.Task[None] | None = None
        # Marca à parte: o mitmproxy cria tarefas "ansiosas", que podem terminar dentro do
        # próprio create_task, antes de a referência devolvida ser guardada.
        self._sending = False
        self._space = asyncio.Event()
        self._space.set()
        self._link_free_at = 0.0
        self._eof_pending = False
        self._close_pending = False

    # --- a interface que o mitmproxy usa ----------------------------------------

    def write(self, data: bytes) -> None:
        if not self._buffer and self._pace() is None:
            self._writer.write(data)
            return
        self._buffer += data
        if len(self._buffer) > HIGH_WATER_BYTES:
            self._space.clear()
        if not self._sending:
            self._sending = True
            self._task = asyncio.get_running_loop().create_task(self._send())

    async def drain(self) -> None:
        await self._space.wait()
        await self._writer.drain()

    def write_eof(self) -> None:
        if self._buffer:
            self._eof_pending = True
        else:
            self._writer.write_eof()

    def close(self) -> None:
        if self._buffer and not self._writer.is_closing():
            self._close_pending = True
        else:
            self._writer.close()

    def is_closing(self) -> bool:
        return self._close_pending or self._writer.is_closing()

    def __getattr__(self, name: str) -> Any:
        # get_extra_info, transport, can_write_eof, wait_closed…: iguais aos do original.
        return getattr(self._writer, name)

    # --- envio ----------------------------------------------------------------------

    async def _send(self) -> None:
        try:
            while self._buffer:
                pace = self._pace()
                size = min(len(self._buffer), pace.mtu) if pace and pace.mtu > 0 else None
                size = size or len(self._buffer)
                if pace is not None:
                    await self._wait_for_link(transmission_seconds(size, pace, self._chance))
                chunk = bytes(self._buffer[:size])
                del self._buffer[:size]
                self._writer.write(chunk)
                if len(self._buffer) <= HIGH_WATER_BYTES:
                    self._space.set()
                await self._writer.drain()
            if self._eof_pending:
                self._writer.write_eof()
            if self._close_pending:
                self._writer.close()
        except (OSError, RuntimeError) as error:
            log.debug("Throttle: conexão encerrada no meio do envio: %s", error)
            self._buffer.clear()
            self._writer.close()
        finally:
            self._space.set()
            self._sending = False

    async def _wait_for_link(self, seconds: float) -> None:
        """O pacote só sai quando a conexão termina de transmiti-lo (fila de um link só)."""
        now = self._clock()
        self._link_free_at = max(now, self._link_free_at) + seconds
        # Pacotes curtos se acumulam e esperam juntos: não vale um sleep por pacote.
        if self._link_free_at - now > _SLEEP_GRANULARITY:
            await self._sleep(self._link_free_at - now)
