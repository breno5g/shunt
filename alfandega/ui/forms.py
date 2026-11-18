"""Formulários gerados a partir das dataclasses de configuração.

Cada campo vira o widget do seu tipo (bool, int, texto, escolha, Location, lista de
textos, lista de itens editáveis); `dataclass_form` devolve o widget e uma função
que lê o valor atual como uma nova instância.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import Field, fields, is_dataclass, replace
from typing import Any, get_args, get_origin, get_type_hints

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk, Pango  # noqa: E402

from ..core.location import Location, location_of_url  # noqa: E402

Reader = Callable[[], Any]
ANY_CHOICE = "(qualquer)"


def text_view(editable: bool = True) -> Gtk.TextView:
    return Gtk.TextView(
        monospace=True,
        editable=editable,
        wrap_mode=Gtk.WrapMode.WORD_CHAR,
        top_margin=8,
        bottom_margin=8,
        left_margin=8,
        right_margin=8,
    )


def scrolled(child: Gtk.Widget, **properties: Any) -> Gtk.ScrolledWindow:
    return Gtk.ScrolledWindow(child=child, vexpand=True, **properties)


def form_dialog(
    parent: Gtk.Widget,
    title: str,
    content: Gtk.Widget,
    action_label: str,
    submit: Callable[[], str | None],
    title_widget: Gtk.Widget | None = None,
    width: int = 820,
    height: int = 700,
) -> None:
    """Diálogo com um botão de ação; `submit` devolve a mensagem de erro ou None.

    O erro aparece dentro do diálogo: um toast ficaria escondido atrás dele.
    """
    dialog = Adw.Dialog(title=title, content_width=width, content_height=height)
    error_label = Gtk.Label(
        xalign=0, wrap=True, css_classes=["error"], margin_start=12, margin_end=12
    )

    def on_click(_button: Gtk.Button) -> None:
        message = submit()
        if message is None:
            dialog.close()
        else:
            error_label.set_label(message)

    button = Gtk.Button(label=action_label, css_classes=["suggested-action"])
    button.connect("clicked", on_click)
    header = Adw.HeaderBar(title_widget=title_widget)
    header.pack_end(button)
    body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_bottom=12)
    body.append(content)
    body.append(error_label)
    layout = Adw.ToolbarView(content=body)
    layout.add_top_bar(header)
    dialog.set_child(layout)
    dialog.present(parent)


def _labelled(label: str, widget: Gtk.Widget) -> Gtk.Box:
    row = Gtk.Box(spacing=12)
    row.append(Gtk.Label(label=label, xalign=0, hexpand=True, wrap=True))
    row.append(widget)
    return row


def _choice(value: str, choices: tuple[str, ...]) -> tuple[Gtk.DropDown, Reader]:
    dropdown = Gtk.DropDown.new_from_strings([choice or ANY_CHOICE for choice in choices])
    dropdown.set_selected(choices.index(value) if value in choices else 0)
    return dropdown, lambda: choices[dropdown.get_selected()]


def _location(value: Location) -> tuple[Gtk.Widget, Reader]:
    """Os cinco campos numa linha só; colar uma URL no host preenche todos."""
    specs = {spec.name: spec for spec in fields(Location)}
    protocol, read_protocol = _choice(value.protocol, specs["protocol"].metadata["choices"])
    entries = {
        name: Gtk.Entry(
            text=getattr(value, name),
            placeholder_text=specs[name].metadata["label"],
            tooltip_text=specs[name].metadata["hint"],
            hexpand=name in ("host", "path"),
            width_chars=6 if name == "port" else 12,
        )
        for name in ("host", "port", "path", "query")
    }

    def on_host_changed(entry: Gtk.Entry) -> None:
        if "://" in entry.get_text():
            pasted = location_of_url(entry.get_text().strip())
            protocol.set_selected(specs["protocol"].metadata["choices"].index(pasted.protocol))
            for name, field_entry in entries.items():
                field_entry.set_text(getattr(pasted, name))

    entries["host"].connect("changed", on_host_changed)
    row = Gtk.Box(spacing=6)
    row.append(protocol)
    for entry in entries.values():
        row.append(entry)

    def read() -> Location:
        # replace() conserva o que este widget não mostra (o "ativa" da localização).
        return replace(
            value,
            protocol=read_protocol(),
            host=entries["host"].get_text().strip(),
            port=entries["port"].get_text().strip(),
            path=entries["path"].get_text().strip(),
            query=entries["query"].get_text().strip(),
        )

    return row, read


def _lines(value: tuple[str, ...]) -> tuple[Gtk.Widget, Reader]:
    view = text_view()
    buffer = view.get_buffer()
    buffer.set_text("\n".join(value))
    frame = scrolled(view, has_frame=True, min_content_height=90)
    return frame, lambda: tuple(line for line in buffer.props.text.splitlines() if line.strip())


class ItemList(Gtk.Box):
    """Lista editável de itens de uma dataclass: adicionar, editar, mover e remover."""

    def __init__(self, items: tuple[Any, ...], item_type: type, title: str) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.items = list(items)
        self._item_type = item_type
        self._title = title
        self._rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"])
        add = Gtk.Button(label="Adicionar", halign=Gtk.Align.START)
        add.connect("clicked", lambda _b: self._edit(None))
        self.append(self._rows)
        self.append(add)
        self._render()

    def value(self) -> tuple[Any, ...]:
        return tuple(self.items)

    def _render(self) -> None:
        self._rows.remove_all()
        for index, item in enumerate(self.items):
            row = Gtk.Box(spacing=6, margin_top=4, margin_bottom=4, margin_start=8, margin_end=8)
            if hasattr(item, "enabled"):
                toggle = Gtk.CheckButton(active=item.enabled, tooltip_text="Ativo")
                toggle.connect("toggled", self._on_toggled, index)
                row.append(toggle)
            row.append(
                Gtk.Label(
                    label=str(item), xalign=0, hexpand=True, ellipsize=Pango.EllipsizeMode.END
                )
            )
            for icon, tooltip, handler in (
                ("document-edit-symbolic", "Editar", lambda _b, i=index: self._edit(i)),
                ("go-up-symbolic", "Subir", lambda _b, i=index: self._move(i, -1)),
                ("go-down-symbolic", "Descer", lambda _b, i=index: self._move(i, 1)),
                ("user-trash-symbolic", "Remover", lambda _b, i=index: self._remove(i)),
            ):
                button = Gtk.Button(icon_name=icon, tooltip_text=tooltip, css_classes=["flat"])
                button.connect("clicked", handler)
                row.append(button)
            self._rows.append(row)
        self._rows.set_visible(bool(self.items))

    def _on_toggled(self, toggle: Gtk.CheckButton, index: int) -> None:
        self.items[index] = replace(self.items[index], enabled=toggle.get_active())

    def _move(self, index: int, step: int) -> None:
        target = index + step
        if 0 <= target < len(self.items):
            self.items[index], self.items[target] = self.items[target], self.items[index]
            self._render()

    def _remove(self, index: int) -> None:
        del self.items[index]
        self._render()

    def _edit(self, index: int | None) -> None:
        current = self._item_type() if index is None else self.items[index]
        content, read = dataclass_form(current)

        def save() -> str | None:
            if index is None:
                self.items.append(read())
            else:
                self.items[index] = read()
            self._render()
            return None

        form_dialog(self, self._title, scrolled(content), "OK", save, width=760, height=620)


def _field_widget(spec: Field[Any], hint: Any, instance: Any) -> tuple[Gtk.Widget, Reader]:
    label, tip, choices = (spec.metadata[key] for key in ("label", "hint", "choices"))
    if spec.metadata.get("choices_from"):
        choices = getattr(instance, spec.metadata["choices_from"])()
    value = getattr(instance, spec.name)
    caption = f"{label} — ex.: {tip}" if tip else label
    if hint is bool:
        check = Gtk.CheckButton(label=label, active=value)
        return check, check.get_active
    if hint is int:
        spin = Gtk.SpinButton.new_with_range(0, 1_000_000, 1)
        spin.set_value(value)
        return _labelled(label, spin), spin.get_value_as_int
    if hint is str and choices:
        dropdown, read = _choice(value, choices)
        return _labelled(label, dropdown), read
    if hint is str:
        entry = Gtk.Entry(text=value, placeholder_text=tip, hexpand=True, width_chars=28)
        return _labelled(label, entry), lambda: entry.get_text().strip()

    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
    box.append(Gtk.Label(label=caption, xalign=0, wrap=True, css_classes=["heading"]))
    if hint is Location:
        widget, read = _location(value)
    elif get_origin(hint) is tuple and get_args(hint)[0] is str:
        widget, read = _lines(value)
    elif get_origin(hint) is tuple:
        item_list = ItemList(value, get_args(hint)[0], label)
        widget, read = item_list, item_list.value
    elif is_dataclass(hint):
        widget, read = dataclass_form(value)
        widget.set_margin_start(12)
    else:
        raise TypeError(f"Campo {spec.name} tem um tipo sem widget: {hint}")
    box.append(widget)
    return box, read


def dataclass_form[T](instance: T) -> tuple[Gtk.Box, Callable[[], T]]:
    """Formulário vertical para `instance` e a função que lê o resultado."""
    hints = get_type_hints(type(instance))
    box = Gtk.Box(
        orientation=Gtk.Orientation.VERTICAL,
        spacing=10,
        margin_top=12,
        margin_bottom=12,
        margin_start=12,
        margin_end=12,
    )
    readers: dict[str, Reader] = {}
    for spec in fields(instance):  # type: ignore[arg-type]
        widget, readers[spec.name] = _field_widget(spec, hints[spec.name], instance)
        box.append(widget)
    return box, lambda: replace(instance, **{name: read() for name, read in readers.items()})  # type: ignore[type-var]
