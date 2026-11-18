"""Aba Gráfico: linha do tempo das requisições (quando começaram e quanto duraram)."""

from __future__ import annotations

from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
import cairo  # noqa: E402
from gi.repository import Gtk  # noqa: E402

from ..proxy.engine import FlowRow  # noqa: E402

ROW_HEIGHT = 22
LABEL_WIDTH = 260
MAX_ROWS = 300
BAR_COLOR = (0.21, 0.52, 0.89)
ERROR_COLOR = (0.88, 0.11, 0.14)
CURRENT_COLOR = (0.2, 0.82, 0.48)


def bar_span(row: FlowRow, first_start: float, total_seconds: float) -> tuple[float, float]:
    """Posição e largura da barra da requisição, como frações (0 a 1) do período."""
    duration = (row.duration_ms or 0) / 1000
    if total_seconds <= 0:
        return 0.0, 1.0
    return (row.started - first_start) / total_seconds, max(duration / total_seconds, 0.004)


class TimelineChart(Gtk.DrawingArea):
    def __init__(self) -> None:
        super().__init__(hexpand=True, vexpand=True)
        self._rows: list[FlowRow] = []
        self._current_id = ""
        self.set_draw_func(self._draw)

    def set_rows(self, rows: list[FlowRow], current_id: str = "") -> None:
        self._rows = sorted(rows, key=lambda row: row.started)[:MAX_ROWS]
        self._current_id = current_id
        self.set_content_height(ROW_HEIGHT * (len(self._rows) + 1))
        self.queue_draw()

    def export_png(self, path: Path, width: int = 1400) -> None:
        """Grava o gráfico como imagem (o "Export Chart" do Charles)."""
        height = ROW_HEIGHT * (len(self._rows) + 1)
        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, width, max(height, ROW_HEIGHT))
        context = cairo.Context(surface)
        context.set_source_rgb(1, 1, 1)
        context.paint()
        self._paint(context, width, (0.1, 0.1, 0.1, 1.0))
        surface.write_to_png(str(path))

    def _draw(
        self, _area: Gtk.DrawingArea, context: cairo.Context, width: int, _height: int
    ) -> None:
        text = self.get_color()
        self._paint(context, width, (text.red, text.green, text.blue, text.alpha))

    def _paint(
        self, context: cairo.Context, width: int, text: tuple[float, float, float, float]
    ) -> None:
        if not self._rows:
            return
        first_start = self._rows[0].started
        last_end = max(row.started + (row.duration_ms or 0) / 1000 for row in self._rows)
        total = last_end - first_start
        chart_width = max(width - LABEL_WIDTH - 12, 50)
        context.set_font_size(12)
        for index, row in enumerate(self._rows):
            top = index * ROW_HEIGHT
            context.set_source_rgba(*text)
            context.move_to(6, top + 15)
            context.show_text(f"{row.method} {row.path}"[:38])
            start, length = bar_span(row, first_start, total)
            is_failure = row.status == "erro" or row.status.startswith(("4", "5"))
            color = (
                CURRENT_COLOR
                if row.id == self._current_id
                else ERROR_COLOR
                if is_failure
                else BAR_COLOR
            )
            context.set_source_rgba(*color, 0.85)
            context.rectangle(
                LABEL_WIDTH + start * chart_width, top + 4, length * chart_width, ROW_HEIGHT - 8
            )
            context.fill()
        context.set_source_rgba(*text[:3], 0.7)
        context.move_to(LABEL_WIDTH, len(self._rows) * ROW_HEIGHT + 15)
        context.show_text(f"período: {total * 1000:.0f} ms · {len(self._rows)} requisições")
