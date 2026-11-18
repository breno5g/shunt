"""Conversão de sessões pela linha de comando (como o `charles convert`)."""

from __future__ import annotations

from pathlib import Path

from .proxy.engine import Engine


def convert(source: Path, target: Path) -> int:
    """Lê `source` e grava em `target`; os formatos saem dos sufixos. Devolve quantos flows.

    Levanta ValueError se a entrada não puder ser lida.
    """
    # shortcut: sobe o motor numa porta livre só para reaproveitar a leitura e a escrita
    # de sessões (o HAR é gravado por um comando do mitmproxy); separar quando isso pesar.
    engine = Engine(lambda row: None, port=0)
    engine.start()
    try:
        engine.load_session(source)
        return engine.save_session(target)
    finally:
        engine.stop()
