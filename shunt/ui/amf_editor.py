"""Editor de corpos AMF: uma linha por valor editável, com busca pelo caminho."""

from __future__ import annotations

from collections.abc import Callable

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gtk, Pango  # noqa: E402

from ..core.amf import AmfField, amf_fields, amf_with_fields  # noqa: E402
from ..i18n import tr  # noqa: E402
from .forms import form_dialog  # noqa: E402

MAX_ROWS = 2000
"""Acima disto a lista fica lenta no GTK: mostra-se o começo e a busca acha o resto."""


class AmfFieldsEditor(Gtk.Box):
    def __init__(self, fields: list[AmfField]) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_top=6)
        self._fields = fields
        self._entries: dict[str, Gtk.Entry] = {}
        self.search = Gtk.SearchEntry(placeholder_text=tr("Filtrar pelo caminho"), margin_start=6)
        self.search.connect("search-changed", lambda _e: self._render())
        self._rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self._note = Gtk.Label(xalign=0, wrap=True, margin_start=6)
        self.append(self.search)
        self.append(Gtk.ScrolledWindow(child=self._rows, vexpand=True))
        self.append(self._note)
        self._render()

    def changes(self) -> dict[str, str]:
        """Só os valores que o usuário mudou."""
        current = {field.path: field.value for field in self._fields}
        return {
            path: entry.get_text()
            for path, entry in self._entries.items()
            if entry.get_text() != current[path]
        }

    def _render(self) -> None:
        needle = self.search.get_text().lower()
        shown = [field for field in self._fields if needle in field.path.lower()]
        self._rows.remove_all()
        for field in shown[:MAX_ROWS]:
            entry = self._entries.get(field.path)
            if entry is None:
                entry = self._entries[field.path] = Gtk.Entry(text=field.value, hexpand=True)
            elif entry.get_parent() is not None:
                entry.get_parent().remove(entry)  # type: ignore[union-attr]
            row = Gtk.Box(spacing=6, margin_top=2, margin_bottom=2, margin_start=6, margin_end=6)
            label = Gtk.Label(
                label=f"{field.path}  ({field.kind})",
                xalign=0,
                width_chars=40,
                max_width_chars=60,
                ellipsize=Pango.EllipsizeMode.START,
                tooltip_text=field.path,
            )
            row.append(label)
            row.append(entry)
            self._rows.append(row)
        hidden = len(shown) - MAX_ROWS
        self._note.set_label(
            tr("Mais {hidden} valores: use o filtro para chegar a eles.").format(hidden=hidden)
            if hidden > 0
            else ""
        )


def open_amf_editor(parent: Gtk.Widget, body: bytes, on_apply: Callable[[bytes], None]) -> None:
    """Abre o editor; `on_apply` recebe o pacote com os valores trocados.

    Levanta ValueError se o corpo não for AMF ou não tiver nada editável.
    """
    fields = amf_fields(body)
    if not fields:
        raise ValueError(tr("Este pacote AMF não tem valores editáveis."))
    editor = AmfFieldsEditor(fields)

    def apply() -> str | None:
        try:
            on_apply(amf_with_fields(body, editor.changes()))
        except ValueError as error:
            return str(error)
        return None

    form_dialog(parent, "Editar AMF", editor, tr("Aplicar"), apply, width=1000, height=640)
