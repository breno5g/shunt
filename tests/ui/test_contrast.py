"""Contraste (WCAG 2.1) das cores próprias do Shunt, nos dois temas.

As superfícies, o texto e o jade vêm do style.css (os blocos window.gt-dark e window.gt-light,
as cores da família); aviso e erro são os do libadwaita (1.6 a 1.9), compostos como o GTK os
desenha. Mínimos: 4,5:1 para texto, 3:1 para faixas e ícones.
"""

import math
import re

import pytest

from shunt.core.settings import HIGHLIGHT_COLORS

pytest.importorskip("gi")

from shunt.ui.app import STYLE_FILE

RGB = tuple[float, float, float]
STYLE = STYLE_FILE.read_text()
GNOME_PALETTE = {  # --red-3, --orange-3… usados pelas marcações
    "vermelho": "#e01b24",
    "laranja": "#ff7800",
    "amarelo": "#f6d32d",
    "verde": "#33d17a",
    "azul": "#3584e4",
    "roxo": "#9141ac",
    "cinza": "#9a9996",
}
ADWAITA: dict[str, dict[str, object]] = {  # o que continua vindo do libadwaita
    "claro": {"dark": False, "warning": "#e5a50a", "error": "#e01b24"},
    "escuro": {"dark": True, "warning": "#cd9309", "error": "#c01c28"},
}


def family(theme: str) -> dict[str, str]:
    """Os tokens de cor de um tema, lidos do bloco window.gt-dark ou window.gt-light."""
    block = re.search(
        rf"window\.gt-{'dark' if theme == 'escuro' else 'light'} > \* \{{(.*?)\}}", STYLE, re.DOTALL
    )
    assert block, theme
    return dict(re.findall(r"--([a-z-]+): (#[0-9a-f]{6});", block.group(1)))


THEMES: dict[str, dict[str, object]] = {
    name: base
    | {
        "view": family(name)["view-bg-color"],
        "window": family(name)["window-bg-color"],
        "text": family(name)["window-fg-color"],
        "jade": family(name)["gt-jade"],
        "accent_text": family(name)["accent-color"],
    }
    for name, base in ADWAITA.items()
}


def token(pattern: str) -> float:
    """A porcentagem de um token ou regra do style.css, como fração."""
    found = re.search(pattern, STYLE, re.DOTALL)
    assert found, pattern
    return int(found.group(1)) / 100


def rgb(value: str) -> RGB:
    return tuple(int(value[i : i + 2], 16) / 255 for i in (1, 3, 5))  # type: ignore[return-value]


def linear(channel: float) -> float:
    return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4


def gamma(channel: float) -> float:
    return 12.92 * channel if channel <= 0.0031308 else 1.055 * channel ** (1 / 2.4) - 0.055


def standalone(value: str, dark: bool) -> RGB:
    """As cores de texto do libadwaita (--accent-color, --error-color…): a cor de fundo com
    a luminosidade OKLab limitada a 0,5 no tema claro e a no mínimo 0,85 no escuro."""
    r, g, b = (linear(c) for c in rgb(value))
    lms = [
        0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b,
        0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b,
        0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b,
    ]
    l_, m_, s_ = (math.copysign(abs(x) ** (1 / 3), x) for x in lms)
    lightness = 0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_
    a = 1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_
    b2 = 0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_
    lightness = max(lightness, 0.85) if dark else min(lightness, 0.5)
    l3 = (lightness + 0.3963377774 * a + 0.2158037573 * b2) ** 3
    m3 = (lightness - 0.1055613458 * a - 0.0638541728 * b2) ** 3
    s3 = (lightness - 0.0894841775 * a - 1.2914855480 * b2) ** 3
    out = (
        4.0767416621 * l3 - 3.3077115913 * m3 + 0.2309699292 * s3,
        -1.2684380046 * l3 + 2.6097574011 * m3 - 0.3413193965 * s3,
        -0.0041960863 * l3 - 0.7034186147 * m3 + 1.7076147010 * s3,
    )
    return tuple(min(1.0, max(0.0, gamma(c))) for c in out)  # type: ignore[return-value]


def over(front: RGB, back: RGB, alpha: float) -> RGB:
    return tuple(alpha * f + (1 - alpha) * b for f, b in zip(front, back, strict=True))  # type: ignore[return-value]


def ratio(first: RGB, second: RGB) -> float:
    def luminance(color: RGB) -> float:
        r, g, b = (linear(c) for c in color)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    high, low = sorted((luminance(first), luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def pairs(theme: dict[str, object]) -> list[tuple[str, float, float]]:
    """(o que é, contraste, mínimo) para cada combinação que o app desenha."""
    dark = bool(theme["dark"])
    view, window = rgb(str(theme["view"])), rgb(str(theme["window"]))
    text = rgb(str(theme["text"]))
    jade, accent_text = rgb(str(theme["jade"])), rgb(str(theme["accent_text"]))
    secondary = token(r"--gt-secondary-opacity: (\d+)%")
    marks = token(r"--gt-mark-opacity: (\d+)%")
    found: list[tuple[str, float, float]] = []
    alpha = token(r"--gt-tone-attention-bg: color-mix\(in srgb, var\(--gt-jade\) (\d+)%")
    found.append(("pílula attention", ratio(accent_text, over(jade, view, alpha)), 4.5))
    for tone in ("warning", "error"):
        color = str(theme[tone])
        alpha = token(rf"--gt-tone-{tone}-bg: color-mix\(in srgb, var\(--[a-z-]+\) (\d+)%")
        pill = over(rgb(color), view, alpha)
        found.append((f"pílula {tone}", ratio(standalone(color, dark), pill), 4.5))
    tool = over(jade, window, token(r"button\.gt-tool:checked,.*?--gt-jade\) (\d+)%"))
    found.append(("ferramenta ligada", ratio(accent_text, tool), 4.5))
    found.append(("indicador e faixa de atenção", ratio(accent_text, view), 3.0))
    found.append(("faixa de erro", ratio(standalone(str(theme["error"]), dark), view), 3.0))
    selected = over(accent_text, view, 0.24)
    grounds = {"lista": view, "seleção": selected} | {
        f"marcação {name}": over(rgb(GNOME_PALETTE[name]), view, marks) for name in HIGHLIGHT_COLORS
    }
    for ground_name, ground in grounds.items():
        found.append((f"texto na {ground_name}", ratio(text, ground), 4.5))
        found.append(
            (f"secundário na {ground_name}", ratio(over(text, ground, secondary), ground), 4.5)
        )
    return found


@pytest.mark.parametrize("theme", THEMES)
def test_every_colour_of_ours_meets_the_wcag_minimum(theme: str) -> None:
    failing = [
        (what, round(value, 2)) for what, value, minimum in pairs(THEMES[theme]) if value < minimum
    ]
    assert failing == []
