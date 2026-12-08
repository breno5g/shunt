"""Onde ficam a configuração, os perfis e o log (padrão XDG), sem depender do GTK."""

from __future__ import annotations

import os
from pathlib import Path


def _xdg(variable: str, fallback: str) -> Path:
    value = os.environ.get(variable, "")
    return Path(value) if value else Path.home() / fallback


def config_file() -> Path:
    """O arquivo de configuração; SHUNT_CONFIG (opção --config) troca por outro."""
    chosen = os.environ.get("SHUNT_CONFIG", "")
    if chosen:
        return Path(chosen).expanduser()
    return _xdg("XDG_CONFIG_HOME", ".config") / "shunt" / "config.json"


def profiles_directory() -> Path:
    return _xdg("XDG_CONFIG_HOME", ".config") / "shunt" / "perfis"


def certificate_cache() -> Path:
    """Onde ficam os certificados de servidor já abertos (PKCS#12 → PEM), só do dono."""
    return _xdg("XDG_CACHE_HOME", ".cache") / "shunt" / "certificados"


def log_file() -> Path:
    return _xdg("XDG_STATE_HOME", ".local/state") / "shunt" / "shunt.log"


OLD_NAME = "alfandega"  # o nome do app até 0.5.0


def migrate_old_directories() -> None:
    """Uma vez só: move as pastas do nome antigo (configuração, cache, log) para as do Shunt.

    Só quando a pasta nova ainda não existe. O cache vai junto porque guarda chaves abertas,
    que a limpeza do próprio app só alcança na pasta nova. OSError se a mudança falhar.
    """
    for variable, fallback in (
        ("XDG_CONFIG_HOME", ".config"),
        ("XDG_CACHE_HOME", ".cache"),
        ("XDG_STATE_HOME", ".local/state"),
    ):
        old = _xdg(variable, fallback) / OLD_NAME
        new = old.with_name("shunt")
        if old.is_dir() and not new.exists():
            old.rename(new)
