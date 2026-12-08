"""Os numerais em pontos da família Graticule, desenhados (não é uma fonte).

As mesmas formas 5×7 do dots.js do design system: só números e seus separadores; unidades e
palavras ficam na fonte de texto, ao lado.
"""

from __future__ import annotations

import math

import cairo
import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GLib, GObject, Gtk  # noqa: E402

GLYPHS = {
    "0": ("01110", "10001", "10001", "10001", "10001", "10001", "01110"),
    "1": ("00100", "01100", "00100", "00100", "00100", "00100", "01110"),
    "2": ("01110", "10001", "00001", "00010", "00100", "01000", "11111"),
    "3": ("11111", "00010", "00100", "00010", "00001", "10001", "01110"),
    "4": ("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    "5": ("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
    "6": ("00110", "01000", "10000", "11110", "10001", "10001", "01110"),
    "7": ("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    "8": ("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    "9": ("01110", "10001", "10001", "01111", "00001", "00010", "01100"),
    ":": ("0", "0", "1", "0", "1", "0", "0"),
    ".": ("0", "0", "0", "0", "0", "0", "1"),
    ",": ("0", "0", "0", "0", "0", "1", "1"),
    "%": ("11001", "11010", "00010", "00100", "01000", "01011", "10011"),
    "-": ("000", "000", "000", "111", "000", "000", "000"),
}
Square = tuple[float, float, float, bool]  # x, y, lado, aceso


def layout(text: str, height: float) -> tuple[float, list[Square]]:
    """A largura e os quadrados de `text` com `height` de altura.

    Abaixo de 20 px os pontos crescem e os apagados somem (como no dots.js): pequenos demais,
    eles só sujariam o número.
    """
    small = height < 20
    pitch = height / 7
    half = pitch * (0.47 if small else 0.41)
    x = 0.0
    squares: list[Square] = []
    for char in text:
        glyph = GLYPHS.get(char)
        if glyph is None:
            continue
        for row, bits in enumerate(glyph):
            for column, bit in enumerate(bits):
                if bit == "1" or not small:
                    left = x + column * pitch + pitch / 2 - half
                    squares.append((left, row * pitch + pitch / 2 - half, 2 * half, bit == "1"))
        x += (len(glyph[0]) + 1) * pitch
    return max(0.0, x - pitch), squares


def split_size(size: int) -> tuple[str, str]:
    """ "1,8 kB" → ("1,8", "kB"): o número vai em pontos, a unidade em texto."""
    number, _space, unit = GLib.format_size(size).replace("\u00a0", " ").rpartition(" ")
    return number, unit


class Dots(Gtk.DrawingArea):
    """Um número em pontos, na cor do texto à volta; o leitor de tela lê o número."""

    __gtype_name__ = "GtDots"
    text = GObject.Property(type=str, default="")

    def __init__(self, height: int, text: str = "", css_classes: list[str] | None = None) -> None:
        super().__init__(
            valign=Gtk.Align.CENTER,
            accessible_role=Gtk.AccessibleRole.IMG,
            css_classes=css_classes or [],
        )
        self._height = height
        self.set_content_height(height)
        self.set_draw_func(self._draw)
        self.connect("notify::text", lambda *_: self._changed())
        self.set_property("text", text)
        self._changed()

    def _text(self) -> str:
        return str(self.get_property("text"))

    def _changed(self) -> None:
        width, _squares = layout(self._text(), self._height)
        self.set_content_width(math.ceil(width))
        self.update_property([Gtk.AccessibleProperty.LABEL], [self._text()])
        self.queue_draw()

    def _draw(self, _area: Gtk.DrawingArea, cr: cairo.Context, _width: int, _height: int) -> None:
        color = self.get_color()
        _width_used, squares = layout(self._text(), self._height)
        for lit in (True, False):
            alpha = color.alpha if lit else color.alpha * 0.07
            cr.set_source_rgba(color.red, color.green, color.blue, alpha)
            for x, y, side, on in squares:
                if on == lit:
                    cr.rectangle(x, y, side, side)
            cr.fill()
