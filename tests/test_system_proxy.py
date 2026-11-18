import pytest
from gi.repository import Gio

from alfandega import system_proxy
from alfandega.system_proxy import SCHEMA, SystemProxy

pytestmark = pytest.mark.skipif(
    not system_proxy.is_available(), reason="esquema de proxy do GNOME ausente"
)


class DescribeSystemProxy:
    """Usa um backend em memória: o proxy de verdade da máquina nunca é tocado."""

    def _read(self, backend: Gio.SettingsBackend) -> tuple[str, str, int]:
        http = Gio.Settings.new_with_backend(f"{SCHEMA}.http", backend)
        mode = Gio.Settings.new_with_backend(SCHEMA, backend).get_string("mode")
        return mode, http.get_string("host"), http.get_int("port")

    def test_points_the_system_at_the_proxy_and_restores_it(self) -> None:
        backend = Gio.memory_settings_backend_new()
        before = self._read(backend)
        proxy = SystemProxy(backend)
        assert not proxy.enabled

        proxy.enable("127.0.0.1", 8888)
        proxy.enable("127.0.0.1", 9999)  # religar não perde o estado original
        assert proxy.enabled and self._read(backend) == ("manual", "127.0.0.1", 9999)

        proxy.disable()
        assert not proxy.enabled and self._read(backend) == before

    def test_disabling_without_enabling_changes_nothing(self) -> None:
        backend = Gio.memory_settings_backend_new()
        before = self._read(backend)
        SystemProxy(backend).disable()
        assert self._read(backend) == before
