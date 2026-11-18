"""Diálogo de perfis: salvar as configurações atuais com um nome e alternar entre elas."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk  # noqa: E402

from ..core import profiles  # noqa: E402
from ..core.settings import Settings  # noqa: E402


def open_profiles(
    parent: Gtk.Widget,
    directory: Path,
    current: Callable[[], Settings],
    apply: Callable[[Settings], str | None],
) -> None:
    """`current` lê as configurações em uso; `apply` aplica um perfil e devolve o erro ou None."""
    dialog = Adw.Dialog(title="Perfis", content_width=520, content_height=460)
    rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"])
    message = Gtk.Label(xalign=0, wrap=True)
    name_entry = Gtk.Entry(placeholder_text="Nome do perfil", hexpand=True)

    def attempt(action: Callable[[], str | None]) -> None:
        try:
            message.set_label(action() or "")
        except (ValueError, OSError) as error:
            message.set_label(str(error))
        render()

    def load(name: str) -> str | None:
        return apply(profiles.load(directory, name)) or f"Perfil {name!r} aplicado."

    def delete(name: str) -> str | None:
        profiles.delete(directory, name)
        return f"Perfil {name!r} excluído."

    def save() -> str | None:
        name = name_entry.get_text()
        profiles.save(directory, name, current())
        return f"Configurações atuais salvas em {name.strip()!r}."

    def render() -> None:
        rows.remove_all()
        for name in profiles.names(directory):
            row = Gtk.Box(spacing=6, margin_top=4, margin_bottom=4, margin_start=8, margin_end=8)
            row.append(Gtk.Label(label=name, xalign=0, hexpand=True))
            for label, handler in (("Aplicar", load), ("Excluir", delete)):
                button = Gtk.Button(label=label)
                button.connect("clicked", lambda _b, h=handler, n=name: attempt(lambda: h(n)))
                row.append(button)
            rows.append(row)
        rows.set_visible(bool(profiles.names(directory)))

    save_button = Gtk.Button(label="Salvar atual", css_classes=["suggested-action"])
    save_button.connect("clicked", lambda _b: attempt(save))
    save_row = Gtk.Box(spacing=6)
    save_row.append(name_entry)
    save_row.append(save_button)
    content = Gtk.Box(
        orientation=Gtk.Orientation.VERTICAL,
        spacing=12,
        margin_top=12,
        margin_bottom=12,
        margin_start=12,
        margin_end=12,
    )
    for widget in (save_row, Gtk.ScrolledWindow(child=rows, vexpand=True), message):
        content.append(widget)
    layout = Adw.ToolbarView(content=content)
    layout.add_top_bar(Adw.HeaderBar())
    dialog.set_child(layout)
    render()
    dialog.present(parent)
