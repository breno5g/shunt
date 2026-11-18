"""Proxy do sistema no GNOME (equivalente ao "macOS Proxy"/"Windows Proxy" do Charles)."""

from __future__ import annotations

import logging

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio  # noqa: E402

log = logging.getLogger(__name__)

SCHEMA = "org.gnome.system.proxy"
_PROTOCOLS = ("http", "https")


def is_available() -> bool:
    source = Gio.SettingsSchemaSource.get_default()
    return source is not None and source.lookup(SCHEMA, True) is not None


class SystemProxy:
    """Aponta o proxy do sistema para o Alfândega e devolve como estava ao desligar."""

    def __init__(self, backend: Gio.SettingsBackend | None = None) -> None:
        def settings(schema: str) -> Gio.Settings:
            if backend is None:
                return Gio.Settings.new(schema)
            return Gio.Settings.new_with_backend(schema, backend)

        self._root = settings(SCHEMA)
        self._children = {name: settings(f"{SCHEMA}.{name}") for name in _PROTOCOLS}
        self._previous: tuple[str, dict[str, tuple[str, int]]] | None = None

    @property
    def enabled(self) -> bool:
        return self._previous is not None

    def enable(self, host: str, port: int) -> None:
        if self._previous is None:
            self._previous = (
                self._root.get_string("mode"),
                {
                    name: (child.get_string("host"), child.get_int("port"))
                    for name, child in self._children.items()
                },
            )
        for child in self._children.values():
            child.set_string("host", host)
            child.set_int("port", port)
        self._root.set_string("mode", "manual")
        log.info("Proxy do sistema apontado para %s:%s", host, port)

    def disable(self) -> None:
        if self._previous is None:
            return
        mode, endpoints = self._previous
        for name, (host, port) in endpoints.items():
            self._children[name].set_string("host", host)
            self._children[name].set_int("port", port)
        self._root.set_string("mode", mode)
        self._previous = None
        log.info("Proxy do sistema restaurado para o modo %r", mode)
