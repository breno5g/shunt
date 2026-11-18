"""Client Process: descobre qual processo local abriu uma conexão (só Linux, via /proc)."""

from __future__ import annotations

import logging
from pathlib import Path

log = logging.getLogger(__name__)

_ESTABLISHED = "01"


def _socket_inode(local_port: int) -> str | None:
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(table).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            columns = line.split()
            if len(columns) < 10 or columns[3] != _ESTABLISHED:
                continue
            if int(columns[1].rsplit(":", 1)[1], 16) == local_port:
                return columns[9]
    return None


def process_of_local_port(local_port: int) -> str | None:
    """Nome e pid ("firefox (1234)") do processo dono da conexão que sai desta porta.

    Só enxerga processos do mesmo usuário; devolve None se não achar.
    """
    inode = _socket_inode(local_port)
    if inode is None:
        return None
    wanted = f"socket:[{inode}]"
    for process in Path("/proc").iterdir():
        if not process.name.isdigit():
            continue
        try:
            owns_socket = any(
                descriptor.readlink().name == wanted for descriptor in (process / "fd").iterdir()
            )
            if owns_socket:
                return f"{(process / 'comm').read_text().strip()} ({process.name})"
        except OSError:
            continue  # processo de outro usuário, ou que terminou no meio da busca
    return None
