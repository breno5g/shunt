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
from ..i18n import tr  # noqa: E402


def open_profiles(
    parent: Gtk.Widget,
    directory: Path,
    current: Callable[[], Settings],
    apply: Callable[[Settings], str | None],
) -> None:
    """`current` lê as configurações em uso; `apply` aplica um perfil e devolve o erro ou None."""
    dialog = Adw.Dialog(title=tr("Perfis"), content_width=520, content_height=520)
    toasts = Adw.ToastOverlay()
    name_row = Adw.EntryRow(title=tr("Nome do perfil"))
    saved = Adw.PreferencesGroup(title=tr("Perfis salvos"))
    rows: list[Adw.ActionRow] = []
    empty = Adw.StatusPage(
        icon_name="document-save-symbolic",
        title=tr("Nenhum perfil salvo"),
        description=tr("Dê um nome às configurações atuais para voltar a elas depois."),
        css_classes=["compact"],
        vexpand=True,
    )

    def attempt(action: Callable[[], str | None]) -> None:
        try:
            message = action()
        except (ValueError, OSError) as error:
            message = str(error)
        if message:
            toasts.add_toast(Adw.Toast(title=message))
        render()

    def load(name: str) -> str | None:
        return apply(profiles.load(directory, name)) or tr("Perfil {name!r} aplicado.").format(
            name=name
        )

    def delete(name: str) -> str | None:
        profiles.delete(directory, name)
        return tr("Perfil {name!r} excluído.").format(name=name)

    def save() -> str | None:
        name = name_row.get_text()
        profiles.save(directory, name, current())
        name_row.set_text("")
        return tr("Configurações atuais salvas em {strip!r}.").format(strip=name.strip())

    def render() -> None:
        for row in rows:
            saved.remove(row)
        rows.clear()
        for name in profiles.names(directory):
            row = Adw.ActionRow(title=name, use_markup=False)
            use = Gtk.Button(label=tr("Aplicar"), valign=Gtk.Align.CENTER)
            use.connect("clicked", lambda _b, n=name: attempt(lambda: load(n)))
            remove = Gtk.Button(
                icon_name="user-trash-symbolic",
                tooltip_text=tr("Excluir"),
                valign=Gtk.Align.CENTER,
                css_classes=["flat"],
            )
            remove.connect("clicked", lambda _b, n=name: attempt(lambda: delete(n)))
            row.add_suffix(use)
            row.add_suffix(remove)
            saved.add(row)
            rows.append(row)
        saved.set_visible(bool(rows))
        empty.set_visible(not rows)

    save_button = Gtk.Button(
        label=tr("Salvar"), valign=Gtk.Align.CENTER, css_classes=["suggested-action"]
    )
    save_button.connect("clicked", lambda _b: attempt(save))
    name_row.connect("entry-activated", lambda _row: attempt(save))
    name_row.add_suffix(save_button)
    current_group = Adw.PreferencesGroup(title=tr("Salvar as configurações atuais"))
    current_group.add(name_row)
    content = Gtk.Box(
        orientation=Gtk.Orientation.VERTICAL,
        spacing=18,
        margin_top=18,
        margin_bottom=18,
        margin_start=18,
        margin_end=18,
    )
    for widget in (current_group, saved, empty):
        content.append(widget)
    toasts.set_child(Gtk.ScrolledWindow(child=content, vexpand=True))
    layout = Adw.ToolbarView(content=toasts)
    layout.add_top_bar(Adw.HeaderBar())
    dialog.set_child(layout)
    render()
    dialog.present(parent)
