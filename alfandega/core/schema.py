"""Esquema das configurações: metadados para a interface e leitura segura de JSON."""

from __future__ import annotations

import logging
from dataclasses import field, fields, is_dataclass
from typing import Any, get_args, get_origin, get_type_hints

log = logging.getLogger(__name__)


def opt[T](
    default: T,
    label: str,
    hint: str = "",
    choices: tuple[str, ...] = (),
    choices_from: str = "",
) -> T:
    """Campo de configuração com o que a interface precisa para montar o formulário.

    `choices_from` nomeia um método da própria dataclass que devolve as escolhas, para
    listas que dependem de outros campos (ex.: perfis salvos pelo usuário).
    """
    metadata = {"label": label, "hint": hint, "choices": choices, "choices_from": choices_from}
    return field(default=default, metadata=metadata)


def from_json[T](cls: type[T], raw: object) -> T:
    """Monta `cls` a partir de JSON não confiável.

    Todo campo de `cls` precisa de valor padrão: o que faltar ou tiver o tipo
    errado fica no padrão (com aviso no log) em vez de derrubar a leitura.
    """
    if not isinstance(raw, dict):
        return cls()
    hints = get_type_hints(cls)
    values: dict[str, Any] = {}
    for spec in fields(cls):  # type: ignore[arg-type]
        if spec.name not in raw:
            continue
        ok, value = _convert(hints[spec.name], raw[spec.name], spec.metadata.get("choices", ()))
        if ok:
            values[spec.name] = value
        else:
            log.warning("Configuração %s.%s ignorada: %r", cls.__name__, spec.name, raw[spec.name])
    return cls(**values)


def _convert(hint: Any, raw: object, choices: tuple[str, ...]) -> tuple[bool, Any]:
    if is_dataclass(hint) and isinstance(hint, type):
        return isinstance(raw, dict), from_json(hint, raw)
    if get_origin(hint) is tuple:
        if not isinstance(raw, list):
            return False, ()
        converted = (_convert(get_args(hint)[0], entry, ()) for entry in raw)
        return True, tuple(value for ok, value in converted if ok)
    if type(raw) is not hint or (choices and raw not in choices):
        return False, None
    return True, raw
