"""Navegador de requisições: visão Estrutura (árvore host › pastas) e Sequência (lista)."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from datetime import datetime
from typing import Any

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gio, GLib, GObject, Gtk, Pango  # noqa: E402

from ..proxy.engine import FlowRow  # noqa: E402

SEARCH_HINT = "Filtrar por método, URL, status, tipo ou nota — ou ~b texto (corpo), ~h cabeçalho"
OTHER_HOSTS = "Outros hosts"


class RowItem(GObject.Object):
    """Uma requisição; as colunas e a árvore ficam ligadas a estas propriedades."""

    method = GObject.Property(type=str)
    status = GObject.Property(type=str)
    host = GObject.Property(type=str)
    path = GObject.Property(type=str)
    content_type = GObject.Property(type=str)
    size = GObject.Property(type=str)
    time = GObject.Property(type=str)
    started = GObject.Property(type=str)
    notes = GObject.Property(type=str)
    extra = GObject.Property(type=GObject.TYPE_STRV)  # pyright: ignore[reportArgumentType]
    css_classes = GObject.Property(type=GObject.TYPE_STRV)  # pyright: ignore[reportArgumentType]

    def __init__(self, row: FlowRow) -> None:
        super().__init__()
        self.update(row)

    def update(self, row: FlowRow) -> None:
        self.row = row
        self.method = row.method
        self.status = "⏸ pausado" if row.intercepted else row.status
        self.host = row.host
        self.path = row.path
        self.content_type = row.content_type.partition(";")[0]
        self.size = GLib.format_size(row.size) if row.size else ""
        self.time = "" if row.duration_ms is None else f"{row.duration_ms} ms"
        self.started = datetime.fromtimestamp(row.started).strftime("%H:%M:%S.%f")[:-3]
        self.notes = row.notes.replace("\n", " ")
        self.extra = list(row.extra)
        self.css_classes = [f"hl-{row.color}"] if row.color else []

    def searchable(self) -> str:
        row = self.row
        return (
            f"{row.method} {row.host}{row.path} {row.status} {row.content_type} {row.notes}".lower()
        )


class Node(GObject.Object):
    """Nó da árvore: host ou pasta (tem filhos) ou requisição (tem `item`)."""

    label = GObject.Property(type=str)
    css_classes = GObject.Property(type=GObject.TYPE_STRV)  # pyright: ignore[reportArgumentType]

    def __init__(self, name: str, parent: Node | None = None, item: RowItem | None = None) -> None:
        super().__init__()
        self.name = name
        self.parent = parent
        self.item = item
        self.children: Gio.ListStore | None = None if item else Gio.ListStore(item_type=Node)
        self.folders: dict[str, Node] = {}
        self.refresh()

    def refresh(self) -> None:
        if self.item is None:
            self.label = self.name
            return
        self.label = f"{self.name}    {self.item.status}".rstrip()
        self.css_classes = self.item.css_classes

    def child_nodes(self) -> list[Node]:
        store = self.children
        nodes = (store.get_item(i) for i in range(store.get_n_items())) if store else ()
        return [node for node in nodes if isinstance(node, Node)]

    def leaves(self) -> Iterator[RowItem]:
        if self.item is not None:
            yield self.item
        for child in self.child_nodes():
            yield from child.leaves()

    def folder(self, name: str) -> Node:
        if name not in self.folders:
            self.folders[name] = Node(name, parent=self)
            assert self.children is not None
            self.children.append(self.folders[name])
        return self.folders[name]


def summary_of(node: Node) -> str:
    rows = [item.row for item in node.leaves()]
    finished = [row for row in rows if row.duration_ms is not None]
    lines = [
        ("Nó", node.name),
        ("Requisições", str(len(rows))),
        ("Concluídas", str(len(finished))),
        ("Com erro", str(sum(row.status == "erro" for row in rows))),
        ("Pausadas", str(sum(row.intercepted for row in rows))),
        ("Tamanho total", GLib.format_size(sum(row.size for row in rows))),
        ("Tempo somado", f"{sum(row.duration_ms or 0 for row in finished)} ms"),
    ]
    if rows:
        first, last = min(row.started for row in rows), max(row.started for row in rows)
        lines.append(("Período", f"{last - first:.1f} s"))
    return "\n".join(f"{label:<15}{value}" for label, value in lines)


def bound_label_factory(
    prop: str, expander: bool = False, extra_index: int | None = None, classes: bool = True
) -> Gtk.SignalListItemFactory:
    """Células cujo texto e destaque acompanham as propriedades do item.

    Serve para listas e para árvores (itens Gtk.TreeListRow); `expander` põe a seta de
    abrir/fechar na célula. Com `extra_index`, o texto é aquela posição da propriedade
    `extra` (colunas de cabeçalho). `classes=False` para itens sem a propriedade css_classes.
    """

    def nth_extra(_binding: GObject.Binding, values: list[str]) -> str:
        return values[extra_index] if extra_index is not None and extra_index < len(values) else ""

    factory = Gtk.SignalListItemFactory()
    bindings: dict[Gtk.ListItem, list[GObject.Binding]] = {}

    def setup(_factory: Gtk.SignalListItemFactory, cell: Gtk.ListItem) -> None:
        label = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
        cell.set_child(Gtk.TreeExpander(child=label) if expander else label)

    def bind(_factory: Gtk.SignalListItemFactory, cell: Gtk.ListItem) -> None:
        child, item = cell.get_child(), cell.get_item()
        if isinstance(item, Gtk.TreeListRow):
            if isinstance(child, Gtk.TreeExpander):
                child.set_list_row(item)
                child = child.get_child()
            item = item.get_item()
        if child is None or item is None:
            return
        flags = GObject.BindingFlags.SYNC_CREATE
        bindings[cell] = [
            item.bind_property(prop, child, "label", flags)
            if extra_index is None
            else item.bind_property("extra", child, "label", flags, nth_extra)
        ]
        if classes:
            bindings[cell].append(item.bind_property("css_classes", child, "css-classes", flags))

    def unbind(_factory: Gtk.SignalListItemFactory, cell: Gtk.ListItem) -> None:
        for binding in bindings.pop(cell, []):
            binding.unbind()

    factory.connect("setup", setup)
    factory.connect("bind", bind)
    factory.connect("unbind", unbind)
    return factory


def _column(
    title: str, prop: str, sort_key: Callable[[FlowRow], Any], expand: bool
) -> Gtk.ColumnViewColumn:
    def compare(first: object, second: object, _data: object = None) -> int:
        assert isinstance(first, RowItem) and isinstance(second, RowItem)
        a, b = sort_key(first.row), sort_key(second.row)
        return (a > b) - (a < b)

    return Gtk.ColumnViewColumn(
        title=title,
        factory=bound_label_factory(prop),
        sorter=Gtk.CustomSorter.new(compare),
        expand=expand,
        resizable=True,
    )


COLUMNS: tuple[tuple[str, str, Callable[[FlowRow], Any], bool], ...] = (
    ("Método", "method", lambda row: row.method, False),
    ("Status", "status", lambda row: row.status, False),
    ("Host", "host", lambda row: row.host, False),
    ("Caminho", "path", lambda row: row.path, True),
    ("Tipo", "content_type", lambda row: row.content_type, False),
    ("Tamanho", "size", lambda row: row.size, False),
    ("Tempo", "time", lambda row: row.duration_ms or 0, False),
    ("Início", "started", lambda row: row.started, False),
    ("Notas", "notes", lambda row: row.notes, False),
)


class FlowBrowser(Gtk.Box):
    """As duas visões da sessão, com filtro em comum.

    `on_selection` é chamado quando a seleção muda; `set_engine_filter` recebe a
    expressão "~..." para o motor avaliar (levanta ValueError se for inválida).
    """

    def __init__(
        self, on_selection: Callable[[], None], set_engine_filter: Callable[[str], None]
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        self.items: dict[str, RowItem] = {}
        self.has_focus_rules = False
        self._on_selection = on_selection
        self._set_engine_filter = set_engine_filter
        self._engine_filter = ""
        self._refilter_queued = False
        self._leaves: dict[str, Node] = {}
        self._root = Node("")

        self.search = Gtk.SearchEntry(placeholder_text=SEARCH_HINT, hexpand=True)
        self.search.connect("search-changed", self._on_search_changed)
        self.only_focused = Gtk.CheckButton(label="Só em foco")
        self.only_focused.connect("toggled", lambda _b: self._queue_refilter())
        self.sort_by_name = Gtk.CheckButton(
            label="A–Z", tooltip_text="Ordenar a Estrutura por nome"
        )
        self.tree_sorter = Gtk.CustomSorter.new(self._compare_nodes)
        self.sort_by_name.connect(
            "toggled", lambda _b: self.tree_sorter.changed(Gtk.SorterChange.DIFFERENT)
        )
        self.filter = Gtk.CustomFilter.new(self._row_passes)
        self.tree_filter = Gtk.CustomFilter.new(self._node_passes)

        self.stack = Gtk.Stack()
        self.stack.add_titled(self._build_structure(), "structure", "Estrutura")
        self.stack.add_titled(self._build_sequence(), "sequence", "Sequência")
        self.stack.connect("notify::visible-child", lambda *_: self._on_selection())
        bar = Gtk.Box(spacing=6, margin_top=6, margin_bottom=6, margin_start=6, margin_end=6)
        self.columns_button = Gtk.MenuButton(
            icon_name="view-column-symbolic", tooltip_text="Colunas da Sequência"
        )
        for widget in (
            Gtk.StackSwitcher(stack=self.stack),
            self.search,
            self.only_focused,
            self.sort_by_name,
            self.columns_button,
        ):
            bar.append(widget)
        self.append(bar)
        self.append(self.stack)

    # --- montagem -----------------------------------------------------------

    def _build_structure(self) -> Gtk.Widget:
        assert self._root.children is not None
        self.tree_model = Gtk.TreeListModel.new(
            self._children_model(self._root) or self._root.children,
            False,
            False,
            self._children_model,
        )
        self.tree_selection = Gtk.SingleSelection(
            model=self.tree_model, autoselect=False, can_unselect=True
        )
        self.tree_selection.connect("notify::selected-item", lambda *_: self._on_selection())
        self.tree = Gtk.ListView(
            model=self.tree_selection, factory=bound_label_factory("label", expander=True)
        )
        return Gtk.ScrolledWindow(child=self.tree, vexpand=True)

    def _build_sequence(self) -> Gtk.Widget:
        self.store = Gio.ListStore(item_type=RowItem)
        self.list = Gtk.ColumnView()
        for title, prop, sort_key, expand in COLUMNS:
            self.list.append_column(_column(title, prop, sort_key, expand))
        self.selection = Gtk.MultiSelection(
            model=Gtk.SortListModel(
                model=Gtk.FilterListModel(model=self.store, filter=self.filter),
                sorter=self.list.get_sorter(),
            )
        )
        self.selection.connect("selection-changed", lambda *_: self._on_selection())
        self.list.set_model(self.selection)
        return Gtk.ScrolledWindow(child=self.list, vexpand=True)

    def set_columns(
        self,
        hidden: tuple[str, ...],
        header_names: tuple[str, ...],
        on_hidden_changed: Callable[[tuple[str, ...]], None],
    ) -> None:
        """Mostra/esconde colunas, recria as de cabeçalho e monta o seletor de colunas."""
        columns = self.list.get_columns()
        for position in reversed(range(len(COLUMNS), columns.get_n_items())):
            extra_column = columns.get_item(position)
            if isinstance(extra_column, Gtk.ColumnViewColumn):
                self.list.remove_column(extra_column)
        for index, name in enumerate(header_names):
            self.list.append_column(
                Gtk.ColumnViewColumn(
                    title=name,
                    factory=bound_label_factory("extra", extra_index=index),
                    resizable=True,
                )
            )
        chooser = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            margin_top=6,
            margin_bottom=6,
            margin_start=6,
            margin_end=6,
        )
        checks: dict[str, Gtk.CheckButton] = {}

        def on_toggled(_check: Gtk.CheckButton) -> None:
            on_hidden_changed(
                tuple(title for title, check in checks.items() if not check.get_active())
            )

        for position in range(columns.get_n_items()):
            column = columns.get_item(position)
            if not isinstance(column, Gtk.ColumnViewColumn):
                continue
            title = column.get_title() or ""
            column.set_visible(title not in hidden)
            checks[title] = Gtk.CheckButton(label=title, active=title not in hidden)
            checks[title].connect("toggled", on_toggled)
            chooser.append(checks[title])
        self.columns_button.set_popover(Gtk.Popover(child=chooser))

    def visible_column_titles(self) -> list[str]:
        columns = self.list.get_columns()
        found = (columns.get_item(position) for position in range(columns.get_n_items()))
        return [
            column.get_title() or ""
            for column in found
            if isinstance(column, Gtk.ColumnViewColumn) and column.get_visible()
        ]

    # --- conteúdo -----------------------------------------------------------

    def upsert(self, row: FlowRow) -> RowItem:
        item = self.items.get(row.id)
        if item is None:
            item = self.items[row.id] = RowItem(row)
            self.store.append(item)
            self._attach(item)
            if self.search.get_text() or self.only_focused.get_active():
                # Uma pasta escondida pelo filtro só reaparece se for reavaliada.
                self._queue_refilter()
            return item
        previous = item.row
        item.update(row)
        if (previous.host, previous.path, previous.focused) != (row.host, row.path, row.focused):
            self._detach(row.id)
            self._attach(item)
        else:
            self._leaves[row.id].refresh()
        visibility = (previous.matches, previous.intercepted, previous.focused)
        if visibility != (row.matches, row.intercepted, row.focused):
            self._queue_refilter()
        return item

    def remove_flows(self, flow_ids: set[str]) -> None:
        for flow_id in flow_ids & self.items.keys():
            found, position = self.store.find(self.items.pop(flow_id))
            if found:
                self.store.remove(position)
            self._detach(flow_id)

    def rebuild_tree(self) -> None:
        """Remonta a árvore (as regras de foco mudam onde cada host fica)."""
        for flow_id in list(self._leaves):
            self._detach(flow_id)
        for item in self.items.values():
            self._attach(item)

    def _attach(self, item: RowItem) -> None:
        row = item.row
        path, _, query = row.path.partition("?")
        segments = [segment for segment in path.split("/") if segment]
        name = segments[-1] if segments else "/"
        folder = self._root
        group = [OTHER_HOSTS] if self.has_focus_rules and not row.focused else []
        for folder_name in (*group, row.host, *segments[:-1]):
            folder = folder.folder(folder_name)
        leaf = Node(f"{name}?{query}" if query else name, parent=folder, item=item)
        assert folder.children is not None
        folder.children.append(leaf)
        self._leaves[row.id] = leaf

    def _detach(self, flow_id: str) -> None:
        node: Node | None = self._leaves.pop(flow_id, None)
        # Remove a folha e as pastas que ficarem vazias por causa dela.
        while node is not None and node.parent is not None:
            parent = node.parent
            assert parent.children is not None
            found, position = parent.children.find(node)
            if found:
                parent.children.remove(position)
            if parent.folders.get(node.name) is node:
                del parent.folders[node.name]
            node = parent if parent.children.get_n_items() == 0 else None

    # --- filtro -------------------------------------------------------------

    def _row_passes(self, item: object, _data: object = None) -> bool:
        return isinstance(item, RowItem) and self._visible(item)

    def _node_passes(self, node: object, _data: object = None) -> bool:
        return isinstance(node, Node) and any(self._visible(item) for item in node.leaves())

    def _children_model(self, node: object, _data: object = None) -> Gio.ListModel | None:
        if not isinstance(node, Node) or node.children is None:
            return None
        visible = Gtk.FilterListModel(model=node.children, filter=self.tree_filter)
        return Gtk.SortListModel(model=visible, sorter=self.tree_sorter)

    def _compare_nodes(self, first: object, second: object, _data: object = None) -> int:
        """Ordem de chegada (empate) ou, com "A–Z" marcado, pastas e requisições por nome."""
        if not self.sort_by_name.get_active():
            return 0
        assert isinstance(first, Node) and isinstance(second, Node)
        a, b = first.name.lower(), second.name.lower()
        return (a > b) - (a < b)

    def _visible(self, item: RowItem) -> bool:
        row = item.row
        if row.intercepted:  # pausado nunca fica escondido pelo filtro
            return True
        if not row.matches or (self.only_focused.get_active() and not row.focused):
            return False
        text = self.search.get_text().strip().lower()
        needle = "" if text.startswith("~") else text  # "~..." já foi avaliado pelo motor
        return needle in item.searchable()

    def _queue_refilter(self) -> None:
        """Refiltra uma vez só, mesmo que muitas linhas mudem de uma vez."""

        def refilter() -> None:
            self._refilter_queued = False
            self.filter.changed(Gtk.FilterChange.DIFFERENT)
            self.tree_filter.changed(Gtk.FilterChange.DIFFERENT)

        if not self._refilter_queued:
            self._refilter_queued = True
            GLib.idle_add(refilter)

    def _on_search_changed(self, entry: Gtk.SearchEntry) -> None:
        text = entry.get_text().strip()
        expression = text if text.startswith("~") else ""
        if expression != self._engine_filter:
            try:
                self._set_engine_filter(expression)
            except ValueError:
                entry.add_css_class("error")
                return
            self._engine_filter = expression
        entry.remove_css_class("error")
        self._queue_refilter()

    # --- seleção ------------------------------------------------------------

    def _in_structure(self) -> bool:
        return self.stack.get_visible_child_name() == "structure"

    def engine_expression(self) -> str:
        """A expressão "~..." deste navegador (o motor só guarda uma por vez)."""
        return self._engine_filter

    def reveal_in_other_view(self) -> None:
        """Troca de visão mantendo a requisição atual selecionada (Show in Structure/Sequence)."""
        row = self.current()
        self.stack.set_visible_child_name("sequence" if self._in_structure() else "structure")
        if row:
            self.select(row.id)

    def selected_node(self) -> Node | None:
        """Nó escolhido na Estrutura (None na Sequência ou sem seleção)."""
        row = self.tree_selection.get_selected_item() if self._in_structure() else None
        node = row.get_item() if isinstance(row, Gtk.TreeListRow) else None
        return node if isinstance(node, Node) else None

    def selected_rows(self) -> list[FlowRow]:
        """Requisições escolhidas: as marcadas na Sequência, ou as do nó na Estrutura."""
        if self._in_structure():
            node = self.selected_node()
            return [item.row for item in node.leaves()] if node else []
        chosen = self.selection.get_selection()
        return self._rows_at(chosen.get_nth(index) for index in range(chosen.get_size()))

    def current(self) -> FlowRow | None:
        """A requisição a detalhar: a folha da árvore, ou a única marcada na lista."""
        if self._in_structure():
            node = self.selected_node()
            return node.item.row if node and node.item else None
        rows = self.selected_rows()
        return rows[0] if len(rows) == 1 else None

    def visible_rows(self) -> list[FlowRow]:
        return self._rows_at(range(self.selection.get_n_items()))

    def _rows_at(self, positions: Iterable[int]) -> list[FlowRow]:
        items = (self.selection.get_item(position) for position in positions)
        return [item.row for item in items if isinstance(item, RowItem)]

    def select(self, flow_id: str) -> None:
        """Seleciona a requisição na visão que estiver aberta, abrindo as pastas."""
        self.filter.changed(Gtk.FilterChange.LESS_STRICT)
        self.tree_filter.changed(Gtk.FilterChange.LESS_STRICT)
        item = self.items[flow_id]
        if not self._in_structure():
            for position in range(self.selection.get_n_items()):
                if self.selection.get_item(position) is item:
                    self.selection.select_item(position, True)
                    self.list.scroll_to(position, None, Gtk.ListScrollFlags.NONE, None)
                    return
            return
        lineage: list[Node] = []
        node: Node | None = self._leaves[flow_id]
        while node is not None and node.parent is not None:
            lineage.append(node)
            node = node.parent
        for ancestor in reversed(lineage):
            position = self._tree_position(ancestor)
            if position is None:
                return
            if ancestor.item is None:
                tree_row = self.tree_model.get_row(position)
                if tree_row is not None:
                    tree_row.set_expanded(True)
            else:
                self.tree_selection.set_selected(position)
                self.tree.scroll_to(position, Gtk.ListScrollFlags.NONE, None)

    def _tree_position(self, node: Node) -> int | None:
        for position in range(self.tree_model.get_n_items()):
            tree_row = self.tree_model.get_row(position)
            if tree_row is not None and tree_row.get_item() is node:
                return position
        return None
