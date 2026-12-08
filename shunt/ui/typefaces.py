"""As fontes da família Graticule (Hanken Grotesk e Newsreader), que o Shunt leva consigo.

Ficam em `fonts/`, com as licenças (SIL OFL 1.1). São registradas só para este processo, no
fontconfig, antes de a primeira janela medir texto; nada é instalado no sistema.
"""

from __future__ import annotations

import ctypes
import logging
from pathlib import Path

log = logging.getLogger(__name__)

FONTS_DIRECTORY = Path(__file__).with_name("fonts")
FAMILIES = ("Hanken Grotesk", "Newsreader")


def register(directory: Path = FONTS_DIRECTORY) -> bool:
    """Põe as fontes de `directory` à disposição do Pango; sem elas, o CSS cai nas do sistema."""
    try:
        fontconfig = ctypes.CDLL("libfontconfig.so.1")
    except OSError as error:
        log.warning("Fontes da família não carregadas (sem fontconfig): %s", error)
        return False
    fontconfig.FcConfigGetCurrent.restype = ctypes.c_void_p
    fontconfig.FcConfigAppFontAddDir.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    fontconfig.FcConfigAppFontAddDir.restype = ctypes.c_int
    added = bool(
        fontconfig.FcConfigAppFontAddDir(fontconfig.FcConfigGetCurrent(), bytes(directory))
    )
    if not added:
        log.warning("Fontes da família não carregadas de %s", directory)
    return added
