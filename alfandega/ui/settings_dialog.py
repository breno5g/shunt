"""Diálogo de configurações: uma página por ferramenta, gerada das dataclasses."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import fields, replace

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gtk  # noqa: E402

from ..core.settings import Settings  # noqa: E402
from ..i18n import tr  # noqa: E402
from .forms import Reader, dataclass_form, form_dialog, scrolled  # noqa: E402


def open_settings(
    parent: Gtk.Widget,
    settings: Settings,
    apply: Callable[[Settings], str | None],
    page: str | None = None,
) -> None:
    """Abre as configurações (na página `page`, se dada).

    `apply` recebe as novas configurações e devolve a mensagem de erro ou None.
    """
    stack = Gtk.Stack(hexpand=True)
    readers: dict[str, Reader] = {}
    for spec in fields(Settings):
        form, readers[spec.name] = dataclass_form(getattr(settings, spec.name))
        stack.add_titled(scrolled(form), spec.name, spec.metadata["label"])
    if page:
        stack.set_visible_child_name(page)
    content = Gtk.Box(vexpand=True)
    # Rolável: com vinte páginas, a barra ditava uma altura mínima maior que a janela.
    sidebar = Gtk.StackSidebar(stack=stack)
    content.append(Gtk.ScrolledWindow(child=sidebar, hscrollbar_policy=Gtk.PolicyType.NEVER))
    content.append(stack)

    def submit() -> str | None:
        return apply(replace(settings, **{name: read() for name, read in readers.items()}))

    form_dialog(parent, tr("Configurações"), content, tr("Aplicar"), submit, width=1000, height=760)
