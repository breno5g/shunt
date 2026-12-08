"""A régua de tempo da Visão geral: as fases de uma requisição numa barra, com marcas embaixo
e uma legenda com o nome e a duração de cada fase.

As fases são cinzas da cor do texto; a espera (o servidor pensando) vai em jade, que é o que
quem depura costuma procurar.
"""

from __future__ import annotations

from math import pi

import cairo
import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gtk  # noqa: E402

from ..i18n import tr  # noqa: E402
from ..proxy.engine import TimingPhase  # noqa: E402

NAMES = {
    "send": tr("Envio"),
    "connect": tr("Conexão"),
    "tls": "TLS",
    "wait": tr("Espera"),
    "receive": tr("Recebimento"),
}
GREYS = (0.35, 0.55, 0.75, 0.45)  # opacidades da cor do texto, uma por fase que não é a espera
BAR_HEIGHT, TICK_GAP, MAJOR_TICK, MINOR_TICK = 10, 4, 8, 5
TICKS = 20  # vinte intervalos; uma marca maior a cada cinco


def _opacity(position: int, key: str) -> float | None:
    """None para a espera (vai em jade); para as outras, um cinza diferente da vizinha."""
    return None if key == "wait" else GREYS[position % len(GREYS)]


class TimingRuler(Gtk.Box):
    def __init__(self) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.phases: tuple[TimingPhase, ...] = ()
        # A classe accent dá à barra a cor jade; o cinza vem da cor do texto da régua.
        self.bar = Gtk.DrawingArea(
            content_height=BAR_HEIGHT + TICK_GAP + MAJOR_TICK, css_classes=["accent"]
        )
        self.bar.set_draw_func(self._draw_bar)
        self.legend = Gtk.FlowBox(
            selection_mode=Gtk.SelectionMode.NONE,
            column_spacing=14,
            row_spacing=4,
            max_children_per_line=len(NAMES),
            homogeneous=False,
        )
        self.append(self.bar)
        self.append(self.legend)

    def set_phases(self, phases: tuple[TimingPhase, ...]) -> None:
        self.phases = phases
        self.legend.remove_all()
        for position, (key, start, end) in enumerate(phases):
            swatch = Gtk.DrawingArea(
                content_width=8, content_height=8, valign=Gtk.Align.CENTER, css_classes=["accent"]
            )
            opacity = _opacity(position, key)
            swatch.set_draw_func(
                lambda area, cr, w, h, opacity=opacity: self._fill(area, cr, 0, w, h, opacity)
            )
            entry = Gtk.Box(spacing=6)
            entry.append(swatch)
            entry.append(
                Gtk.Label(
                    label=f"{NAMES.get(key, key)} {end - start} ms",
                    css_classes=["gt-secondary", "caption", "numeric"],
                )
            )
            self.legend.append(entry)
        self.bar.update_property(
            [Gtk.AccessibleProperty.LABEL],
            [", ".join(f"{NAMES.get(key, key)} {end - start} ms" for key, start, end in phases)],
        )
        self.bar.queue_draw()

    def _fill(
        self,
        area: Gtk.Widget,
        cr: cairo.Context,
        x: float,
        width: float,
        height: float,
        opacity: float | None,
    ) -> None:
        color = area.get_color() if opacity is None else self.get_color()
        alpha = color.alpha if opacity is None else color.alpha * opacity
        cr.set_source_rgba(color.red, color.green, color.blue, alpha)
        cr.rectangle(x, 0, width, height)
        cr.fill()

    def _draw_bar(self, area: Gtk.DrawingArea, cr: cairo.Context, width: int, _h: int) -> None:
        total = max((end for _key, _start, end in self.phases), default=0) or 1
        cr.save()
        _rounded(cr, width, BAR_HEIGHT, 3)
        cr.clip()
        for position, (key, start, end) in enumerate(self.phases):
            x = start / total * width
            span = max(1.0, (end - start) / total * width)  # uma fase de 0 ms ainda aparece
            self._fill(area, cr, x, span, BAR_HEIGHT, _opacity(position, key))
        cr.restore()
        color = self.get_color()
        for tick in range(TICKS + 1):
            major = tick % 5 == 0
            cr.set_source_rgba(color.red, color.green, color.blue, 0.5 if major else 0.2)
            x = min(round(tick / TICKS * (width - 1)), width - 1)
            cr.rectangle(x, BAR_HEIGHT + TICK_GAP, 1, MAJOR_TICK if major else MINOR_TICK)
            cr.fill()


def _rounded(cr: cairo.Context, width: float, height: float, radius: float) -> None:
    cr.new_sub_path()
    cr.arc(width - radius, radius, radius, -pi / 2, 0)
    cr.arc(width - radius, height - radius, radius, 0, pi / 2)
    cr.arc(radius, height - radius, radius, pi / 2, pi)
    cr.arc(radius, radius, radius, pi, 3 * pi / 2)
    cr.close_path()
