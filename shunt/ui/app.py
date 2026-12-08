"""A aplicação GTK: log, estilos, atalhos e a janela."""

from __future__ import annotations

import logging
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gtk  # noqa: E402

from ..core import paths  # noqa: E402
from ..i18n import tr  # noqa: E402
from ..observability import configure_logging, install_exception_hooks  # noqa: E402
from . import typefaces  # noqa: E402
from .window import APP_ICON, SHORTCUTS, Window, use_app_icons  # noqa: E402

log = logging.getLogger(__name__)

APPLICATION_ID = APP_ICON  # o ícone tem o nome do aplicativo, como o GNOME espera
LOG_FILE = paths.log_file()
STYLE_FILE = Path(__file__).with_name("style.css")


def _load_styles() -> None:
    typefaces.register()  # antes da primeira janela: o CSS pede as fontes da família
    provider = Gtk.CssProvider()
    provider.load_from_path(str(STYLE_FILE))
    display = Gdk.Display.get_default()
    if display is not None:
        Gtk.StyleContext.add_provider_for_display(
            display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )


def _startup_failure_window(app: Adw.Application, reason: str) -> None:
    page = Adw.StatusPage(
        icon_name="dialog-error-symbolic",
        title=tr("O Shunt não iniciou"),
        description=tr("{reason}\n\nFeche o outro programa ou abra com --port OUTRA_PORTA.").format(
            reason=reason
        ),
    )
    layout = Adw.ToolbarView(content=page)
    layout.add_top_bar(Adw.HeaderBar())
    Adw.ApplicationWindow(application=app, content=layout, default_width=640, default_height=420)


def run_window(
    host: str, port: int, session_file: Path | None = None, start_throttling: bool = False
) -> int:
    recent_problems = configure_logging(LOG_FILE)
    install_exception_hooks()

    app = Adw.Application(application_id=APPLICATION_ID)
    for action, (keys, _title) in SHORTCUTS.items():
        app.set_accels_for_action(action, [keys])

    def activate(app: Adw.Application) -> None:
        if app.props.active_window is None:
            _load_styles()
            use_app_icons()
            Gtk.Window.set_default_icon_name(APP_ICON)
            try:
                Window(app, host, port, recent_problems, LOG_FILE, session_file, start_throttling)
            except RuntimeError as error:
                log.error("O Shunt não iniciou: %s", error)
                _startup_failure_window(app, str(error))
        if app.props.active_window is not None:
            app.props.active_window.present()

    app.connect("activate", activate)
    return app.run(None)
