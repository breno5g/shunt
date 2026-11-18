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
from ..core.settings import HIGHLIGHT_COLORS  # noqa: E402
from ..observability import configure_logging, install_exception_hooks  # noqa: E402
from .window import Window  # noqa: E402

log = logging.getLogger(__name__)

APPLICATION_ID = "io.github.alfandega"
LOG_FILE = paths.log_file()
HIGHLIGHT_HEX = ("#e01b24", "#ff7800", "#f6d32d", "#33d17a", "#3584e4", "#9141ac", "#9a9996")
ACCELERATORS = {
    "win.compose": "<Ctrl>n",
    "win.open": "<Ctrl>o",
    "win.save": "<Ctrl>s",
    "win.settings": "<Ctrl>comma",
    "win.remove-selected": "Delete",
    "win.new-session": "<Ctrl>t",
    "win.find": "<Ctrl>f",
}


def _load_styles() -> None:
    rules = "".join(
        f".hl-{name} {{ background-color: alpha({color}, 0.32); }}\n"
        for name, color in zip(HIGHLIGHT_COLORS, HIGHLIGHT_HEX, strict=True)
    )
    provider = Gtk.CssProvider()
    provider.load_from_string(rules)
    display = Gdk.Display.get_default()
    if display is not None:
        Gtk.StyleContext.add_provider_for_display(
            display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )


def _startup_failure_window(app: Adw.Application, reason: str) -> None:
    page = Adw.StatusPage(
        icon_name="dialog-error-symbolic",
        title="O Alfândega não iniciou",
        description=f"{reason}\n\nFeche o outro programa ou abra com --port OUTRA_PORTA.",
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
    for action, keys in ACCELERATORS.items():
        app.set_accels_for_action(action, [keys])

    def activate(app: Adw.Application) -> None:
        if app.props.active_window is None:
            _load_styles()
            try:
                Window(app, host, port, recent_problems, LOG_FILE, session_file, start_throttling)
            except RuntimeError as error:
                log.error("O Alfândega não iniciou: %s", error)
                _startup_failure_window(app, str(error))
        if app.props.active_window is not None:
            app.props.active_window.present()

    app.connect("activate", activate)
    return app.run(None)
