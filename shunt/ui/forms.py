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
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from ..core.location import Location, location_of_url  # noqa: E402
from ..i18n import tr  # noqa: E402

Reader = Callable[[], Any]
ANY_CHOICE = tr("(qualquer)")


def text_view(editable: bool = True) -> Gtk.TextView:
    return Gtk.TextView(
        monospace=True,
        editable=editable,
        wrap_mode=Gtk.WrapMode.WORD_CHAR,
        top_margin=12,
        bottom_margin=12,
        left_margin=12,
        right_margin=12,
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

    O erro aparece dentro do diálogo: um toast ficaria escondido atrás dele. Com
    `action_label` vazio não há botão: o diálogo só mostra, e fecha pelo X ou por Esc.
    """
    dialog = Adw.Dialog(title=title, content_width=width, content_height=height)
    # No topo, logo abaixo do título: no pé do diálogo ele ficava fora da área visível
    # quando o conteúdo era mais alto que a janela.
    error_label = Gtk.Label(
        xalign=0,
        wrap=True,
        visible=False,
        css_classes=["error"],
        margin_top=6,
        margin_bottom=6,
        margin_start=18,
        margin_end=18,
    )

    def on_click(_button: Gtk.Button) -> None:
        message = submit()
        if message is None:
            dialog.close()
        else:
            error_label.set_label(message)
            error_label.set_visible(True)

    button = Gtk.Button(label=action_label, css_classes=["suggested-action"])
    button.connect("clicked", on_click)
    header = Adw.HeaderBar(title_widget=title_widget)
    if action_label:
        header.pack_end(button)
    layout = Adw.ToolbarView(content=content)
    layout.add_top_bar(header)
    layout.add_top_bar(error_label)
    dialog.set_child(layout)
    dialog.present(parent)


def _group(label: str, tip: str = "") -> Adw.PreferencesGroup:
    """Grupo com título e, se houver, o exemplo como descrição (os dois são marcação Pango)."""
    return Adw.PreferencesGroup(
        title=GLib.markup_escape_text(label),
        description=GLib.markup_escape_text(tr("ex.: {tip}").format(tip=tip)) if tip else "",
    )


def _choice(value: str, choices: tuple[str, ...]) -> tuple[Gtk.DropDown, Reader]:
    # A escolha fica salva no original; só o que aparece é traduzido.
    dropdown = Gtk.DropDown.new_from_strings([tr(choice) or ANY_CHOICE for choice in choices])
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


class ItemList(Adw.PreferencesGroup):
    """Lista editável de itens de uma dataclass: adicionar, editar, mover e remover."""

    def __init__(self, items: tuple[Any, ...], item_type: type, title: str, tip: str = "") -> None:
        super().__init__(
            title=GLib.markup_escape_text(title),
            description=GLib.markup_escape_text(tr("ex.: {tip}").format(tip=tip)) if tip else "",
        )
        self.items = list(items)
        self._item_type = item_type
        self._title = title
        self._rows: list[Adw.ActionRow] = []
        add = Gtk.Button(
            child=Adw.ButtonContent(icon_name="list-add-symbolic", label=tr("Adicionar")),
            css_classes=["flat"],
        )
        add.connect("clicked", lambda _b: self._edit(None))
        self.set_header_suffix(add)
        self._render()

    def value(self) -> tuple[Any, ...]:
        return tuple(self.items)

    def _render(self) -> None:
        for row in self._rows:
            self.remove(row)
        self._rows = []
        for index, item in enumerate(self.items):
            # O texto do item é dado do usuário (URLs com "&"): nunca marcação.
            row = Adw.ActionRow(title=str(item), use_markup=False, title_lines=1)
            if hasattr(item, "enabled"):
                toggle = Gtk.Switch(
                    active=item.enabled, valign=Gtk.Align.CENTER, tooltip_text=tr("Ativo")
                )
                toggle.connect("notify::active", self._on_toggled, index)
                row.add_prefix(toggle)
            for icon, tooltip, handler in (
                ("document-edit-symbolic", tr("Editar"), lambda _b, i=index: self._edit(i)),
                ("go-up-symbolic", tr("Subir"), lambda _b, i=index: self._move(i, -1)),
                ("go-down-symbolic", tr("Descer"), lambda _b, i=index: self._move(i, 1)),
                ("user-trash-symbolic", tr("Remover"), lambda _b, i=index: self._remove(i)),
            ):
                button = Gtk.Button(
                    icon_name=icon,
                    tooltip_text=tooltip,
                    valign=Gtk.Align.CENTER,
                    css_classes=["flat"],
                )
                button.connect("clicked", handler)
                row.add_suffix(button)
            self.add(row)
            self._rows.append(row)

    def _on_toggled(self, toggle: Gtk.Switch, _property: object, index: int) -> None:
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
    """O widget de um campo: uma linha de preferência para valores simples, ou um grupo
    com título para os compostos (localização, linhas de texto, listas, sub-formulário)."""
    label, tip, choices = (spec.metadata[key] for key in ("label", "hint", "choices"))
    if spec.metadata.get("choices_from"):
        choices = getattr(instance, spec.metadata["choices_from"])()
    value = getattr(instance, spec.name)
    if hint is bool:
        switch = Adw.SwitchRow(title=label, active=value)
        return switch, switch.get_active
    if hint is int:
        spin = Adw.SpinRow.new_with_range(0, 1_000_000, 1)
        spin.set_title(label)
        spin.set_value(value)
        return spin, lambda: int(spin.get_value())
    if hint is str and choices:
        names = Gtk.StringList.new([tr(choice) or ANY_CHOICE for choice in choices])
        combo = Adw.ComboRow(title=label, model=names)
        combo.set_selected(choices.index(value) if value in choices else 0)
        return combo, lambda: choices[combo.get_selected()]
    if hint is str:
        kind = Adw.PasswordEntryRow if spec.name == "password" else Adw.EntryRow
        entry = kind(title=label, text=value, use_markup=False)
        if tip:
            # O exemplo fica à vista enquanto o campo está vazio, como um placeholder.
            example = Gtk.Label(
                label=tr("ex.: {tip}").format(tip=tip), css_classes=["alf-secondary", "caption"]
            )
            entry.add_suffix(example)
            entry.connect("changed", lambda row: example.set_visible(not row.get_text()))
            example.set_visible(not value)
        return entry, lambda: entry.get_text().strip()

    if get_origin(hint) is tuple and get_args(hint)[0] is not str:
        item_list = ItemList(value, get_args(hint)[0], label, tip)
        return item_list, item_list.value
    group = _group(label, tip)
    if hint is Location:
        widget, read = _location(value)
    elif get_origin(hint) is tuple:
        widget, read = _lines(value)
    elif is_dataclass(hint):
        widget, read = dataclass_form(value, margin=0)
    else:
        raise TypeError(
            tr("Campo {name} tem um tipo sem widget: {hint}").format(name=spec.name, hint=hint)
        )
    group.add(widget)
    return group, read


def dataclass_form[T](instance: T, margin: int = 18) -> tuple[Gtk.Box, Callable[[], T]]:
    """Formulário vertical para `instance` e a função que lê o resultado.

    Campos simples seguidos viram uma lista em caixa só; cada campo composto é um grupo.
    """
    hints = get_type_hints(type(instance))
    box = Gtk.Box(
        orientation=Gtk.Orientation.VERTICAL,
        spacing=18,
        margin_top=margin,
        margin_bottom=margin,
        margin_start=margin,
        margin_end=margin,
    )
    readers: dict[str, Reader] = {}
    rows: Adw.PreferencesGroup | None = None
    for spec in fields(instance):  # type: ignore[arg-type]
        widget, readers[spec.name] = _field_widget(spec, hints[spec.name], instance)
        if isinstance(widget, Adw.PreferencesRow):
            if rows is None:
                rows = Adw.PreferencesGroup()
                box.append(rows)
            rows.add(widget)
        else:
            rows = None
            box.append(widget)
    return box, lambda: replace(instance, **{name: read() for name, read in readers.items()})  # type: ignore[type-var]
