"""Perfis: conjuntos de configurações guardados com um nome, para alternar entre eles."""

from __future__ import annotations

import re
from pathlib import Path

from ..i18n import tr
from . import settings as settings_store
from .settings import Settings

_VALID_NAME = re.compile(r"[\w][\w .\-]{0,63}")


def _file(directory: Path, name: str) -> Path:
    """Levanta ValueError se o nome puder escapar da pasta ou não servir de arquivo."""
    name = name.strip()
    if not _VALID_NAME.fullmatch(name) or name.endswith("."):
        raise ValueError(
            tr("Nome de perfil inválido: use letras, números, espaço, ponto, hífen e sublinhado.")
        )
    return directory / f"{name}.json"


def names(directory: Path) -> list[str]:
    return sorted(path.stem for path in directory.glob("*.json")) if directory.is_dir() else []


def save(directory: Path, name: str, settings: Settings) -> None:
    settings_store.save(_file(directory, name), settings)


def load(directory: Path, name: str) -> Settings:
    """Levanta ValueError se o perfil não existir."""
    path = _file(directory, name)
    if not path.is_file():
        raise ValueError(tr("O perfil {name!r} não existe.").format(name=name))
    return settings_store.load(path)


def delete(directory: Path, name: str) -> None:
    _file(directory, name).unlink(missing_ok=True)
