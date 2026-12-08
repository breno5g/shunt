"""Navegador de requisições: a barra de origens (host › pastas) e a lista em ordem de chegada."""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Iterator
from datetime import datetime
from typing import Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, GObject, Gtk, Pango  # noqa: E402

from ..i18n import N_, tr  # noqa: E402
from ..proxy.engine import FlowRow  # noqa: E402
from .dots import Dots, split_size  # noqa: E402

SEARCH_PLACEHOLDER = tr("Filtrar requisições")
SEARCH_HINT = tr("Por método, URL, status, tipo ou nota — ou ~b texto (corpo), ~h cabeçalho")
OTHER_HOSTS = tr("Outros hosts")
ALL_ORIGINS = tr("Todas as origens")
EMPTY_TITLE = tr("Nenhuma requisição ainda")


SLOW_MS = 1000  # a microbarra de quem passa disso fica no tom de aviso


def micro_width(duration_ms: int | None) -> int:
    """Largura da microbarra de tempo: logarítmica, de 3 a 40 px (10 ms ≈ 10, 1 s ≈ 30)."""
    if duration_ms is None:
        return 0
    return round(max(3, min(40, math.log10(duration_ms + 1) * 10)))


def tone_of(row: FlowRow) -> str:
    """Tom da pílula de status: só o que foge do esperado ganha cor (ver style.css)."""
    if row.intercepted:
        return "attention"
    if row.status == "erro" or row.status.startswith("5"):
        return "error"
    return "warning" if row.status.startswith("4") else ""


def row_classes(row: FlowRow) -> list[str]:
    """Classes da linha: a marcação manual e a faixa de quem precisa de atenção."""
    classes = [f"gt-mark-{row.color}"] if row.color else []
    if row.intercepted:
        classes.append("gt-row-attention")
    elif row.status == "erro":
        classes.append("gt-row-error")
    return classes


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
    pill_classes = GObject.Property(type=GObject.TYPE_STRV)  # pyright: ignore[reportArgumentType]
    breakpoint = GObject.Property(type=bool, default=False)
    mark_hint = GObject.Property(type=str)
    micro_width = GObject.Property(type=int, default=0)
    micro_classes = GObject.Property(type=GObject.TYPE_STRV)  # pyright: ignore[reportArgumentType]
    """A marcação dita em texto: a cor sozinha não chega ao leitor de tela."""

    def __init__(self, row: FlowRow) -> None:
        super().__init__()
        self.update(row)

    def update(self, row: FlowRow) -> None:
        self.row = row
        self.method = row.method
        # "erro" vem do motor como dado (é comparado em vários lugares); só a exibição traduz.
        status = tr("erro") if row.status == "erro" else row.status
        self.status = tr("pausado") if row.intercepted else status or "…"
        self.host = row.host.removeprefix("https://")  # https é o esperado; só o http aparece
        self.path = row.path
        # Só o subtipo ("json", "png"): cabe na coluna; o tipo inteiro está na Visão geral.
        subtype = row.content_type.partition(";")[0].rpartition("/")[2].strip()
        self.content_type = SHORT_TYPES.get(subtype, subtype)
        self.size = GLib.format_size(row.size) if row.size else ""
        self.time = "" if row.duration_ms is None else f"{row.duration_ms} ms"
        self.micro_width = micro_width(row.duration_ms)
        slow = (row.duration_ms or 0) > SLOW_MS
        self.micro_classes = ["gt-micro", "slow"] if slow else ["gt-micro"]
        self.started = datetime.fromtimestamp(row.started).strftime("%H:%M:%S.%f")[:-3]
        self.notes = row.notes.replace("\n", " ")
        self.extra = list(row.extra)
        self.css_classes = row_classes(row)
        self.breakpoint = row.breakpoint
        self.mark_hint = tr("Marcada de {color}").format(color=tr(row.color)) if row.color else ""
        self.pill_classes = ["gt-pill", tone] if (tone := tone_of(row)) else ["gt-pill"]

    def searchable(self) -> str:
        row = self.row
        return (
            f"{row.method} {row.host}{row.path} {row.status} {row.content_type} {row.notes}".lower()
        )


class Node(GObject.Object):
    """Nó da árvore de origens: host ou pasta (tem filhos) ou requisição (tem `item`).

    Só hosts e pastas aparecem na barra lateral; as requisições ficam na lista. Cada pasta
    sabe quantas requisições tem embaixo de si e se alguma está pausada ou falhou.
    """

    label = GObject.Property(type=str)
    count = GObject.Property(type=str)
    has_breakpoint = GObject.Property(type=bool, default=False)
    terminal = GObject.Property(type=bool, default=True)
    css_classes = GObject.Property(type=GObject.TYPE_STRV)  # pyright: ignore[reportArgumentType]

    def __init__(self, name: str, parent: Node | None = None, item: RowItem | None = None) -> None:
        super().__init__()
        self.name = name
        self.parent = parent
        self.item = item
        self.children: Gio.ListStore | None = None if item else Gio.ListStore(item_type=Node)
        self.folders: dict[str, Node] = {}
        self.total = self.paused = self.failed = self.breakpoints = 0
        self.size = 0
        self.tallied: tuple[int, int, int, int] = (0, 0, 0, 0)
        """Numa requisição: o que já somou às pastas acima (pausada, falhou, breakpoint, bytes)."""
        self.label = name.removeprefix("https://")  # https é o esperado; só o http aparece

    def tally(
        self, total: int, paused: int, failed: int, breakpoints: int = 0, size: int = 0
    ) -> None:
        """Soma à contagem deste nó e dos de cima, e atualiza o que a barra lateral mostra."""
        node: Node | None = self
        while node is not None:
            node.total += total
            node.paused += paused
            node.failed += failed
            node.breakpoints += breakpoints
            node.size += size
            node.has_breakpoint = node.breakpoints > 0
            node.count = str(node.total)
            # Pausada pede você agora; falha só informa. Uma faixa por linha: vale a primeira.
            node.css_classes = (
                ["gt-row-attention"] if node.paused else ["gt-row-error"] if node.failed else []
            )
            node = node.parent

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
            self.terminal = False
        return self.folders[name]


def summary_of(node: Node) -> str:
    rows = [item.row for item in node.leaves()]
    finished = [row for row in rows if row.duration_ms is not None]
    lines = [
        (tr("Origem"), node.label or ALL_ORIGINS),
        (tr("Requisições"), str(len(rows))),
        (tr("Concluídas"), str(len(finished))),
        (tr("Com erro"), str(sum(row.status == "erro" for row in rows))),
        (tr("Pausadas"), str(sum(row.intercepted for row in rows))),
        (tr("Tamanho total"), GLib.format_size(sum(row.size for row in rows))),
        (tr("Tempo somado"), f"{sum(row.duration_ms or 0 for row in finished)} ms"),
    ]
    if rows:
        first, last = min(row.started for row in rows), max(row.started for row in rows)
        lines.append((tr("Período"), f"{last - first:.1f} s"))
    return "\n".join(f"{label:<15}{value}" for label, value in lines)


OnMenu = Callable[[GObject.Object, Gtk.Widget, float, float], None]
"""Clique direito: o item da linha, o widget clicado e o ponto do clique dentro dele."""


def _watch_menu_click(
    content: Gtk.Widget, bound: dict[Gtk.Widget, GObject.Object], on_menu: OnMenu
) -> None:
    """Avisa `on_menu` do clique direito em `content`, com o item que estiver ligado a ele.

    O gesto fica no conteúdo da célula (um widget nosso) e o item vem de `bound`, que o
    factory atualiza a cada bind: assim não é preciso tocar nos widgets internos da lista.
    """

    def pressed(gesture: Gtk.GestureClick, _presses: int, x: float, y: float) -> None:
        widget = gesture.get_widget()
        if widget is not None and widget in bound:
            on_menu(bound[widget], widget, x, y)

    click = Gtk.GestureClick(button=Gdk.BUTTON_SECONDARY)
    click.connect("pressed", pressed)
    content.add_controller(click)


LABEL_KINDS: dict[str, dict[str, Any]] = {
    "": {},
    "pill": {"halign": Gtk.Align.START, "ellipsize": Pango.EllipsizeMode.NONE},
    "number": {"xalign": 1, "css_classes": ["numeric"]},
    "timed": {"xalign": 1, "css_classes": ["numeric"]},
    "dim": {"css_classes": ["gt-secondary"], "hexpand": True},
    "flagged": {"hexpand": True},
}
# Rótulos que não podem levar o fundo da linha: a pílula não estica, e o secundário é
# esmaecido por opacidade, que apagaria o fundo junto. Uma caixa em volta leva as classes.
BOXED_KINDS = ("pill", "dim", "flagged")
BREAKPOINT_ICON = "media-playback-pause-symbolic"
BREAKPOINT_HINT = tr("Há um breakpoint ligado para esta requisição")


def breakpoint_mark(hint: str = BREAKPOINT_HINT) -> Gtk.Image:
    """O indicador de breakpoint: na cor da marca, como tudo que espera por você."""
    mark = Gtk.Image(
        icon_name=BREAKPOINT_ICON, tooltip_text=hint, css_classes=["accent"], visible=False
    )
    mark.update_property([Gtk.AccessibleProperty.LABEL], [tr("Breakpoint")])
    return mark


def _none_if_empty(_binding: GObject.Binding, text: str) -> str | None:
    return text or None


def bound_label_factory(
    prop: str,
    expander: bool = False,
    extra_index: int | None = None,
    classes: bool = True,
    kind: str = "",
    on_menu: OnMenu | None = None,
) -> Gtk.SignalListItemFactory:
    """Células cujo texto e destaque acompanham as propriedades do item.

    Serve para listas e para árvores (itens Gtk.TreeListRow); `expander` põe a seta de
    abrir/fechar na célula. Com `extra_index`, o texto é aquela posição da propriedade
    `extra` (colunas de cabeçalho). `classes=False` para itens sem a propriedade css_classes.
    `kind` escolhe o rótulo: "pill" (pílula de status), "number" (alinhado à direita) ou
    "dim" (secundário). `on_menu` recebe o clique direito numa célula.

    A marcação e a faixa da linha vão no conteúdo de cada célula, que o style.css estica
    até as bordas: o GTK não entrega a linha ao factory, e alcançá-la por get_parent()
    derruba o app quando a lista é destruída (ao fechar uma sessão).
    """
    own_classes: list[str] = LABEL_KINDS[kind].get("css_classes", [])

    def nth_extra(_binding: GObject.Binding, values: list[str]) -> str:
        return values[extra_index] if extra_index is not None and extra_index < len(values) else ""

    def with_own_classes(_binding: GObject.Binding, row_classes: list[str] | None) -> list[str]:
        return [*own_classes, *(row_classes or ())]

    factory = Gtk.SignalListItemFactory()
    bindings: dict[Gtk.ListItem, list[GObject.Binding]] = {}
    bound: dict[Gtk.Widget, GObject.Object] = {}

    def setup(_factory: Gtk.SignalListItemFactory, cell: Gtk.ListItem) -> None:
        label = Gtk.Label(**{"xalign": 0, "ellipsize": Pango.EllipsizeMode.END} | LABEL_KINDS[kind])
        content: Gtk.Widget = label
        if expander:
            content = Gtk.TreeExpander(child=label)
        elif kind == "flagged":
            # O slot tem largura fixa mesmo vazio, para os métodos ficarem alinhados.
            slot = Gtk.Box(width_request=16)
            slot.append(breakpoint_mark())
            content = Gtk.Box(spacing=6)
            content.append(slot)
            content.append(label)
        elif kind == "timed":
            # A microbarra encosta no número, que fica à direita como nas outras colunas.
            content = Gtk.Box(spacing=8)
            content.append(Gtk.Box(halign=Gtk.Align.END, hexpand=True, valign=Gtk.Align.CENTER))
            content.append(label)
        elif kind in BOXED_KINDS:
            content = Gtk.Box()
            content.append(label)
        cell.set_child(content)
        if on_menu:
            _watch_menu_click(content, bound, on_menu)

    def bind(_factory: Gtk.SignalListItemFactory, cell: Gtk.ListItem) -> None:
        content, item = cell.get_child(), cell.get_item()
        label = content
        if isinstance(item, Gtk.TreeListRow):
            if isinstance(content, Gtk.TreeExpander):
                content.set_list_row(item)
                label = content.get_child()
            item = item.get_item()
        elif isinstance(content, Gtk.Box):
            label = content.get_last_child()
        if content is None or label is None or item is None:
            return
        bound[content] = item
        flags = GObject.BindingFlags.SYNC_CREATE
        bindings[cell] = [
            item.bind_property(prop, label, "label", flags)
            if extra_index is None
            else item.bind_property("extra", label, "label", flags, nth_extra)
        ]
        if kind == "pill":
            bindings[cell].append(item.bind_property("pill_classes", label, "css-classes", flags))
        bar = content.get_first_child() if kind == "timed" else None
        if bar is not None:
            bindings[cell] += [
                item.bind_property("micro_width", bar, "width-request", flags),
                item.bind_property("micro_width", bar, "visible", flags, _positive),
                item.bind_property("micro_classes", bar, "css-classes", flags),
            ]
        slot = content.get_first_child() if kind == "flagged" else None
        if slot is not None and (mark := slot.get_first_child()) is not None:
            bindings[cell].append(item.bind_property("breakpoint", mark, "visible", flags))
            bindings[cell].append(
                item.bind_property("mark_hint", content, "tooltip-text", flags, _none_if_empty)
            )
        if classes:
            transform = with_own_classes if content is label else None
            bindings[cell].append(
                item.bind_property("css_classes", content, "css-classes", flags, transform)
            )

    def unbind(_factory: Gtk.SignalListItemFactory, cell: Gtk.ListItem) -> None:
        for binding in bindings.pop(cell, []):
            binding.unbind()
        if (content := cell.get_child()) is not None:
            bound.pop(content, None)

    factory.connect("setup", setup)
    factory.connect("bind", bind)
    factory.connect("unbind", unbind)
    return factory


def _column(
    title: str,
    prop: str,
    sort_key: Callable[[FlowRow], Any],
    width: str,
    kind: str,
    on_menu: OnMenu | None = None,
) -> Gtk.ColumnViewColumn:
    def compare(first: object, second: object, _data: object = None) -> int:
        assert isinstance(first, RowItem) and isinstance(second, RowItem)
        a, b = sort_key(first.row), sort_key(second.row)
        return (a > b) - (a < b)

    return Gtk.ColumnViewColumn(
        id=title,
        title=tr(title),
        factory=bound_label_factory(prop, kind=kind, on_menu=on_menu),
        sorter=Gtk.CustomSorter.new(compare),
        expand=width == EXPAND,
        resizable=True,
    )


# Subtipos longos encurtados na coluna Tipo, que assim reserva a largura de "binary" e não a de
# "javascript": o Caminho, que é o que mais identifica uma requisição, ficava com a sobra mínima.
# O tipo completo segue na Visão geral.
SHORT_TYPES = {
    "javascript": "js",
    "x-javascript": "js",
    "x-www-form-urlencoded": "form",
    "octet-stream": "binary",
    "plain": "text",
}

# As colunas curtas têm largura inicial fixa (o usuário ainda pode arrastar) para o que
# sobra ir todo para o Caminho, em vez de ser repartido e truncar tudo um pouco. A largura
# é a de um texto de exemplo, medida na fonte em uso: em pixels fixos, o texto grande da
# acessibilidade cortava "DELETE" e os tempos.
EXPAND, NATURAL = "*", ""
FLAG_SLOT = 22  # o indicador de breakpoint (16 px) e o espaço até o método
MICRO_SLOT = 48  # a microbarra mais larga (40 px) e o espaço até o número
CELL_PADDING = 12
# título, propriedade do RowItem, chave de ordenação, largura, tipo de rótulo (LABEL_KINDS).
# O título no original é o id da coluna (é o que fica salvo em "colunas escondidas");
# a tela mostra a tradução.
COLUMNS: tuple[tuple[str, str, Callable[[FlowRow], Any], str, str], ...] = (
    (N_("Método"), "method", lambda row: row.method, "OPTIONS", "flagged"),
    (N_("Status"), "status", lambda row: row.status, NATURAL, "pill"),
    (N_("Host"), "host", lambda row: row.host, "api.exemplo.com", ""),
    (N_("Caminho"), "path", lambda row: row.path, EXPAND, ""),
    (N_("Tipo"), "content_type", lambda row: row.content_type, "binary", "dim"),
    (N_("Tamanho"), "size", lambda row: row.size, "1000 bytes", "number"),
    (N_("Tempo"), "time", lambda row: row.duration_ms or 0, "000000 ms", "timed"),
    (N_("Início"), "started", lambda row: row.started, "00:00:00.000", "number"),
    (N_("Notas"), "notes", lambda row: row.notes, tr("uma nota de algumas palavras"), ""),
)
HOST_COLUMN = next(i for i, column in enumerate(COLUMNS) if column[1] == "host")
TYPE_COLUMN = next(i for i, column in enumerate(COLUMNS) if column[1] == "content_type")


def _positive(_binding: GObject.Binding, value: int) -> bool:
    return value > 0


def _as_text(_binding: GObject.Binding, value: int) -> str:
    return str(value)


def _origin_factory(on_menu: OnMenu) -> Gtk.SignalListItemFactory:
    """Linha da barra de origens: nome, contagem e a faixa de quem precisa de atenção."""
    factory = Gtk.SignalListItemFactory()
    bindings: dict[Gtk.ListItem, list[GObject.Binding]] = {}
    bound: dict[Gtk.Widget, GObject.Object] = {}

    def setup(_factory: Gtk.SignalListItemFactory, cell: Gtk.ListItem) -> None:
        box = Gtk.Box(spacing=6)
        box.append(Gtk.Label(xalign=0, hexpand=True, ellipsize=Pango.EllipsizeMode.END))
        box.append(breakpoint_mark(tr("Há breakpoint ligado para requisições daqui")))
        box.append(Dots(11, css_classes=["gt-secondary"]))
        expander = Gtk.TreeExpander(child=box)
        cell.set_child(expander)
        _watch_menu_click(expander, bound, on_menu)

    def bind(_factory: Gtk.SignalListItemFactory, cell: Gtk.ListItem) -> None:
        expander, tree_row = cell.get_child(), cell.get_item()
        if not isinstance(expander, Gtk.TreeExpander) or not isinstance(tree_row, Gtk.TreeListRow):
            return
        node, box = tree_row.get_item(), expander.get_child()
        name = box.get_first_child() if box else None
        mark = name.get_next_sibling() if name else None
        count = box.get_last_child() if box else None
        if node is None or name is None or mark is None or count is None:
            return
        expander.set_list_row(tree_row)
        bound[expander] = node
        flags = GObject.BindingFlags.SYNC_CREATE
        bindings[cell] = [
            node.bind_property("label", name, "label", flags),
            node.bind_property("label", name, "tooltip-text", flags),
            node.bind_property("count", count, "text", flags, _as_text),
            node.bind_property("has_breakpoint", mark, "visible", flags),
            node.bind_property("terminal", expander, "hide-expander", flags),
            node.bind_property("css_classes", expander, "css-classes", flags),
        ]

    def unbind(_factory: Gtk.SignalListItemFactory, cell: Gtk.ListItem) -> None:
        for binding in bindings.pop(cell, []):
            binding.unbind()
        if (content := cell.get_child()) is not None:
            bound.pop(content, None)

    factory.connect("setup", setup)
    factory.connect("bind", bind)
    factory.connect("unbind", unbind)
    return factory


def _tally_of(row: FlowRow) -> tuple[int, int, int, int]:
    return int(row.intercepted), int(row.status == "erro"), int(row.breakpoint), row.size


class PausedStrip(Gtk.Revealer):
    """Uma linha acima da lista quando uma requisição pausada espera e não é a que está aberta.

    Abrir leva a ela; Continuar a libera como está (sem abrir, não há edição a aplicar).
    """

    def __init__(self) -> None:
        super().__init__(transition_type=Gtk.RevealerTransitionType.SLIDE_DOWN)
        self.flow_id = ""
        self.method = Gtk.Label(css_classes=["gt-secondary"])
        self.target = Gtk.Label(
            xalign=0, hexpand=True, ellipsize=Pango.EllipsizeMode.MIDDLE, css_classes=["heading"]
        )
        self.open_button = Gtk.Button(label=tr("Abrir"))
        self.continue_button = Gtk.Button(
            label=tr("Continuar"),
            css_classes=["suggested-action"],
            tooltip_text=tr("Libera a requisição pausada como está"),
        )
        box = Gtk.Box(spacing=12, css_classes=["gt-strip"])
        box.append(Gtk.Label(label=tr("Pausada").upper(), css_classes=["gt-caps"]))
        for widget in (self.method, self.target, self.open_button, self.continue_button):
            box.append(widget)
        self.set_child(box)

    def point_at(self, row: FlowRow | None) -> None:
        self.set_reveal_child(row is not None)
        if row is not None:
            self.flow_id = row.id
            self.method.set_label(row.method)
            self.target.set_label(f"{row.host.removeprefix('https://')}{row.path}")


class FlowBrowser(Gtk.Box):
    """Navegador de uma sessão: a barra de origens (hosts e pastas) e a lista de requisições.

    Escolher uma origem estreita a lista, que continua em ordem de chegada. `on_selection` é
    chamado quando a seleção muda; `set_engine_filter` recebe a expressão "~..." para o motor
    avaliar (levanta ValueError se for inválida). `empty_state` é o que aparece enquanto a
    sessão não tem nenhuma requisição.
    """

    def __init__(
        self,
        on_selection: Callable[[], None],
        set_engine_filter: Callable[[str], None],
        empty_state: Gtk.Widget | None = None,
        flow_menu: Gio.MenuModel | None = None,
        origin_menu: Gio.MenuModel | None = None,
    ) -> None:
        """`flow_menu` e `origin_menu` são o que o clique direito abre na lista e nas origens."""
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        self.items: dict[str, RowItem] = {}
        self.has_focus_rules = False
        self._on_selection = on_selection
        self._set_engine_filter = set_engine_filter
        self._engine_filter = ""
        self._refilter_queued = False
        self._follow_queued = False
        self._tree_refilter_queued = False
        self._hidden_columns: tuple[str, ...] = ()
        self._compact = False
        self._leaves: dict[str, Node] = {}
        self._root = Node("")

        self.search = Gtk.SearchEntry(
            placeholder_text=SEARCH_PLACEHOLDER, tooltip_text=SEARCH_HINT, hexpand=True
        )
        # O nome é o curto; a sintaxe vai na descrição (sem isso, o leitor de tela lia a dica).
        self.search.update_property(
            [Gtk.AccessibleProperty.LABEL, Gtk.AccessibleProperty.DESCRIPTION],
            [SEARCH_PLACEHOLDER, SEARCH_HINT],
        )
        self.search.connect("search-changed", self._on_search_changed)
        self.only_focused = Gtk.ToggleButton(
            label=tr("Só em foco"),
            tooltip_text=tr("Mostrar só os hosts em foco"),
            css_classes=["gt-tool"],
        )
        self.only_focused.connect("toggled", lambda _b: self._queue_refilter())
        self.sort_by_name = Gtk.ToggleButton(
            icon_name="view-sort-ascending-symbolic",
            tooltip_text=tr("Ordenar as origens por nome"),
            css_classes=["flat"],
            valign=Gtk.Align.CENTER,
        )
        self.tree_sorter = Gtk.CustomSorter.new(self._compare_nodes)
        self.sort_by_name.connect(
            "toggled", lambda _b: self.tree_sorter.changed(Gtk.SorterChange.DIFFERENT)
        )
        self.filter = Gtk.CustomFilter.new(self._row_passes)
        self.tree_filter = Gtk.CustomFilter.new(self._node_passes)

        self.split = Adw.OverlaySplitView(
            sidebar=self._build_origins(),
            content=self._build_sequence(),
            min_sidebar_width=180,
            max_sidebar_width=220,
            sidebar_width_fraction=0.25,
        )
        self.flow_popover = self._context_popover(self.list, flow_menu)
        self.origin_popover = self._context_popover(self.tree, origin_menu)
        self.sidebar_button = Gtk.ToggleButton(
            icon_name="sidebar-show-symbolic", tooltip_text=tr("Mostrar ou esconder as origens")
        )
        self.split.bind_property(
            "show-sidebar",
            self.sidebar_button,
            "active",
            GObject.BindingFlags.SYNC_CREATE | GObject.BindingFlags.BIDIRECTIONAL,
        )
        self.columns_button = Gtk.MenuButton(
            icon_name="view-column-symbolic", tooltip_text=tr("Colunas da lista")
        )
        bar = Gtk.Box(spacing=6, margin_top=6, margin_bottom=6, margin_start=6, margin_end=6)
        for widget in (self.sidebar_button, self.search, self.only_focused, self.columns_button):
            bar.append(widget)

        self.loading = Adw.StatusPage()
        self.loading.set_paintable(Adw.SpinnerPaintable.new(self.loading))
        self.pages = Gtk.Stack(vexpand=True)
        self.empty_state = empty_state or Adw.StatusPage(title=EMPTY_TITLE)
        self.pages.add_named(self.empty_state, "empty")
        self.pages.add_named(self.loading, "loading")
        self.pages.add_named(self.split, "split")
        self.paused_strip = PausedStrip()
        self.append(bar)
        self.append(self.paused_strip)
        self.append(self.pages)
        self._is_loading = False

    # --- montagem -----------------------------------------------------------

    def _build_origins(self) -> Gtk.Widget:
        # "is not None", e não "or": um modelo de lista vazio é falso em Python, e a raiz
        # ficaria sem o filtro e sem a ordenação.
        hosts = self._children_model(self._root)
        assert hosts is not None
        self.tree_model = Gtk.TreeListModel.new(hosts, False, False, self._children_model)
        self.tree_selection = Gtk.SingleSelection(
            model=self.tree_model, autoselect=False, can_unselect=True
        )
        self.tree_selection.connect("notify::selected-item", lambda *_: self._on_origin_changed())
        self.tree = Gtk.ListView(
            model=self.tree_selection,
            factory=_origin_factory(self._on_origin_menu),
            css_classes=["navigation-sidebar", "gt-origins"],
            tab_behavior=Gtk.ListTabBehavior.ITEM,
        )
        self.tree.update_property([Gtk.AccessibleProperty.LABEL], [tr("Origens")])
        self._open_by_key(self.tree, self._open_origin_menu)
        everything = Gtk.Box(spacing=6)
        everything.append(Gtk.Label(label=ALL_ORIGINS, xalign=0, hexpand=True))
        total = Dots(11, css_classes=["gt-secondary"])
        self._root.bind_property("count", total, "text", GObject.BindingFlags.SYNC_CREATE, _as_text)
        everything.append(total)
        self.all_origins = Gtk.ListBox(css_classes=["navigation-sidebar"], hexpand=True)
        self.all_origins.append(everything)
        self.all_origins.update_property([Gtk.AccessibleProperty.LABEL], [ALL_ORIGINS])
        self.all_origins.select_row(self.all_origins.get_row_at_index(0))
        self.all_origins.connect(
            "row-selected", lambda _list, row: row is not None and self._clear_origin()
        )
        top = Gtk.Box(margin_end=6)
        top.append(self.all_origins)
        top.append(self.sort_by_name)
        origins = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        origins.append(top)
        origins.append(Gtk.ScrolledWindow(child=self.tree, vexpand=True))
        origins.append(self._build_totals())
        return origins

    def _build_totals(self) -> Gtk.Widget:
        """O card da sessão, no pé das origens: requisições, bytes recebidos e falhas."""
        self.totals_card = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            spacing=8,
            visible=False,
            css_classes=["card", "gt-totals"],
        )
        self.totals_card.append(
            Gtk.Label(label=tr("Sessão").upper(), xalign=0, css_classes=["gt-caps"])
        )
        figures = Gtk.Box(spacing=18)
        self.totals: list[tuple[Dots, Gtk.Label]] = []
        for _ in range(3):
            value, unit = Dots(16), Gtk.Label(xalign=0, css_classes=["gt-secondary", "caption"])
            column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            column.append(value)
            column.append(unit)
            figures.append(column)
            self.totals.append((value, unit))
        self.totals_card.append(figures)
        return self.totals_card

    def _show_strip(self) -> None:
        current = self.current()
        paused = self.next_paused(current.id if current else "") if self._root.paused else ""
        waiting = paused and not (current and current.id == paused)
        self.paused_strip.point_at(self.items[paused].row if waiting else None)

    def _show_totals(self) -> None:
        root = self._root
        self.totals_card.set_visible(root.total > 0)
        number, unit = split_size(root.size)
        figures = (
            (str(root.total), tr("requisição") if root.total == 1 else tr("requisições")),
            (number, tr("{unit} recebidos").format(unit=unit)),
            (str(root.failed), tr("falhou") if root.failed == 1 else tr("falharam")),
        )
        for (value, unit_label), (text, words) in zip(self.totals, figures, strict=True):
            value.set_property("text", text)
            unit_label.set_label(words)
        failed = self.totals[2][0]
        failed.set_css_classes(["error"] if root.failed else [])

    def _build_sequence(self) -> Gtk.Widget:
        self.store = Gio.ListStore(item_type=RowItem)
        # Tab entra na lista e sai dela; entre as linhas, as setas. Com uma parada por
        # linha, passar pela lista custava uma tecla por requisição.
        self.list = Gtk.ColumnView(
            css_classes=["data-table", "gt-flows"], tab_behavior=Gtk.ListTabBehavior.ITEM
        )
        self.list.update_property([Gtk.AccessibleProperty.LABEL], [tr("Requisições")])
        for title, prop, sort_key, width, kind in COLUMNS:
            self.list.append_column(_column(title, prop, sort_key, width, kind, self._on_row_menu))
        self._size_columns()
        settings = Gtk.Settings.get_default()
        if settings is not None:  # texto maior ou outra fonte: mede de novo
            for name in ("notify::gtk-xft-dpi", "notify::gtk-font-name"):
                settings.connect(name, lambda *_: self._size_columns())
        self._open_by_key(self.list, self._open_row_menu)
        self.selection = Gtk.MultiSelection(
            model=Gtk.SortListModel(
                model=Gtk.FilterListModel(model=self.store, filter=self.filter),
                sorter=self.list.get_sorter(),
            )
        )
        self.selection.connect("selection-changed", lambda *_: self._on_selection())
        self.selection.connect("selection-changed", lambda *_: self._show_strip())
        self.selection.connect("items-changed", lambda *_: self._show_page())
        self.list.set_model(self.selection)
        self._scroller = Gtk.ScrolledWindow(child=self.list, vexpand=True)

        clear = Gtk.Button(label=tr("Limpar filtro"), halign=Gtk.Align.CENTER)
        clear.connect("clicked", lambda _b: self.clear_filters())
        self.no_match = Adw.StatusPage(
            icon_name="edit-find-symbolic", child=clear, css_classes=["compact"]
        )
        self.results = Gtk.Stack()
        self.results.add_named(self._scroller, "rows")
        self.results.add_named(self.no_match, "no-match")
        return self.results

    def set_columns(
        self,
        hidden: tuple[str, ...],
        header_names: tuple[str, ...],
        on_hidden_changed: Callable[[tuple[str, ...]], None],
    ) -> None:
        """Mostra/esconde colunas, recria as de cabeçalho e monta o seletor de colunas."""
        self._hidden_columns = hidden
        columns = self.list.get_columns()
        for position in reversed(range(len(COLUMNS), columns.get_n_items())):
            extra_column = columns.get_item(position)
            if isinstance(extra_column, Gtk.ColumnViewColumn):
                self.list.remove_column(extra_column)
        for index, name in enumerate(header_names):
            self.list.append_column(
                Gtk.ColumnViewColumn(
                    id=name,
                    title=name,
                    factory=bound_label_factory(
                        "extra", extra_index=index, on_menu=self._on_row_menu
                    ),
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
            key = column.get_id() or ""
            column.set_visible(key not in hidden)
            checks[key] = Gtk.CheckButton(label=column.get_title(), active=key not in hidden)
            checks[key].connect("toggled", on_toggled)
            chooser.append(checks[key])
        self.columns_button.set_popover(Gtk.Popover(child=chooser))
        self._show_situational_columns()

    def _size_columns(self) -> None:
        """Largura das colunas curtas: o texto de exemplo (ou o título) na fonte em uso."""
        columns = self.list.get_columns()
        for position, (title, _prop, _key, sample, kind) in enumerate(COLUMNS):
            column = columns.get_item(position)
            if not isinstance(column, Gtk.ColumnViewColumn) or sample in (EXPAND, NATURAL):
                continue
            widest = max(
                self.list.create_pango_layout(text).get_pixel_size()[0]
                for text in (sample, tr(title))
            )
            slot = {"flagged": FLAG_SLOT, "timed": MICRO_SLOT}.get(kind, 0)
            column.set_fixed_width(widest + CELL_PADDING + slot)

    def visible_column_titles(self) -> list[str]:
        """As colunas à vista, pelo título original (o que fica salvo, seja qual for a língua)."""
        columns = self.list.get_columns()
        found = (columns.get_item(position) for position in range(columns.get_n_items()))
        return [
            column.get_id() or ""
            for column in found
            if isinstance(column, Gtk.ColumnViewColumn) and column.get_visible()
        ]

    def set_compact(self, compact: bool) -> None:
        """Janela média (abaixo de 1280 px): a coluna Tipo sai; o tipo segue na Visão geral."""
        self._compact = compact
        self._show_situational_columns()

    def _show_situational_columns(self) -> None:
        """Colunas que dependem do momento, sempre dentro das que o usuário deixou à vista.

        Com uma origem escolhida o host é o mesmo em toda linha: a coluna só ocuparia espaço.
        """
        origin = self.selected_node()
        many_hosts = origin is None or (origin.parent is self._root and origin.name == OTHER_HOSTS)
        columns = self.list.get_columns()
        for position, shown in ((HOST_COLUMN, many_hosts), (TYPE_COLUMN, not self._compact)):
            column = columns.get_item(position)
            if isinstance(column, Gtk.ColumnViewColumn):
                column.set_visible(shown and column.get_id() not in self._hidden_columns)

    def set_loading(self, message: str) -> None:
        """Mostra `message` com um indicador de espera no lugar da lista; "" volta ao normal."""
        self._is_loading = bool(message)
        self.loading.set_title(message)
        self._show_page()

    def _show_page(self) -> None:
        """Escolhe entre a lista, o estado vazio, a espera e o "filtro sem resultado"."""
        self.pages.set_visible_child_name(
            "loading" if self._is_loading else "split" if self.items else "empty"
        )
        if self.selection.get_n_items() or not self.items:
            self.results.set_visible_child_name("rows")
            return
        text, origin = self.search.get_text().strip(), self.selected_node()
        self.no_match.set_title(
            tr("Nenhuma requisição corresponde a “{text}”").format(text=text)
            if text
            else tr("Nenhuma requisição neste recorte")
        )
        narrowing = [tr("Origem: {label}").format(label=origin.label)] if origin else []
        narrowing += [tr("Só em foco")] if self.only_focused.get_active() else []
        self.no_match.set_description(" · ".join(narrowing))
        self.results.set_visible_child_name("no-match")

    def clear_filters(self) -> None:
        self.search.set_text("")
        self.only_focused.set_active(False)
        self._clear_origin()

    # --- conteúdo -----------------------------------------------------------

    def upsert(self, row: FlowRow) -> RowItem:
        item = self.items.get(row.id)
        if item is None:
            item = self.items[row.id] = RowItem(row)
            follow = self._at_end()
            self.store.append(item)
            self._attach(item)
            if self.search.get_text() or self.only_focused.get_active():
                # Uma pasta escondida pelo filtro só reaparece se for reavaliada.
                self._queue_refilter()
            if follow:
                self._follow()
            self._show_page()
            self._show_totals()
            self._show_strip()
            return item
        previous = item.row
        item.update(row)
        if (previous.host, previous.path, previous.focused) != (row.host, row.path, row.focused):
            self._detach(row.id)
            self._attach(item)
        else:
            self._retally(self._leaves[row.id])
        visibility = (previous.matches, previous.intercepted, previous.focused)
        if visibility != (row.matches, row.intercepted, row.focused):
            self._queue_refilter()
        self._show_totals()
        self._show_strip()
        return item

    def remove_flows(self, flow_ids: set[str]) -> None:
        for flow_id in flow_ids & self.items.keys():
            found, position = self.store.find(self.items.pop(flow_id))
            if found:
                self.store.remove(position)
            self._detach(flow_id)
        self._show_page()
        self._show_totals()
        self._show_strip()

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
        new_folder = False
        for folder_name in (*group, row.host, *segments[:-1]):
            new_folder = new_folder or folder_name not in folder.folders
            folder = folder.folder(folder_name)
        leaf = Node(f"{name}?{query}" if query else name, parent=folder, item=item)
        assert folder.children is not None
        folder.children.append(leaf)
        self._leaves[row.id] = leaf
        folder.tally(1, 0, 0)
        self._retally(leaf)
        if new_folder:
            # A pasta entrou na árvore vazia, e vazia o filtro a esconde: reavalia com a folha.
            self._queue_tree_refilter()

    def _retally(self, leaf: Node) -> None:
        """Leva às pastas de cima o que mudou na requisição (pausou, liberou, falhou)."""
        if leaf.item is None or leaf.parent is None:
            return
        now = _tally_of(leaf.item.row)
        if now != leaf.tallied:
            leaf.parent.tally(
                0, *(after - before for after, before in zip(now, leaf.tallied, strict=True))
            )
            leaf.tallied = now

    def _detach(self, flow_id: str) -> None:
        node: Node | None = self._leaves.pop(flow_id, None)
        if node is not None and node.parent is not None:
            node.parent.tally(-1, *(-value for value in node.tallied))
        # Remove a folha e as pastas que ficarem vazias por causa dela.
        while node is not None and node.parent is not None:
            parent = node.parent
            assert parent.children is not None
            found, position = parent.children.find(node)
            if found:
                parent.children.remove(position)
            if parent.folders.get(node.name) is node:
                del parent.folders[node.name]
                parent.terminal = not parent.folders
            node = parent if parent.children.get_n_items() == 0 else None

    def _at_end(self) -> bool:
        adjustment = self._scroller.get_vadjustment()
        return adjustment.get_value() + adjustment.get_page_size() >= adjustment.get_upper() - 2

    def _follow(self) -> None:
        """Acompanha o fim da lista enquanto o usuário estiver no fim dela."""

        def scroll() -> bool:
            self._follow_queued = False
            last = self.selection.get_n_items() - 1
            if last >= 0:
                self.list.scroll_to(last, None, Gtk.ListScrollFlags.NONE, None)
            return GLib.SOURCE_REMOVE

        if not self._follow_queued:
            self._follow_queued = True
            GLib.idle_add(scroll)

    # --- filtro -------------------------------------------------------------

    def _row_passes(self, item: object, _data: object = None) -> bool:
        return isinstance(item, RowItem) and self._visible(item)

    def _node_passes(self, node: object, _data: object = None) -> bool:
        # A barra lateral só tem hosts e pastas, e só os que têm alguma requisição à vista.
        return (
            isinstance(node, Node)
            and node.item is None
            and any(self._matches(item) for item in node.leaves())
        )

    def _children_model(self, node: object, _data: object = None) -> Gio.ListModel | None:
        if not isinstance(node, Node) or node.children is None:
            return None
        visible = Gtk.FilterListModel(model=node.children, filter=self.tree_filter)
        return Gtk.SortListModel(model=visible, sorter=self.tree_sorter)

    def _compare_nodes(self, first: object, second: object, _data: object = None) -> int:
        """Ordem de chegada (empate) ou, com a ordenação por nome ligada, de A a Z."""
        if not self.sort_by_name.get_active():
            return 0
        assert isinstance(first, Node) and isinstance(second, Node)
        a, b = first.name.lower(), second.name.lower()
        return (a > b) - (a < b)

    def _matches(self, item: RowItem) -> bool:
        """Passa na busca, no "Só em foco" e no filtro do motor (sem contar a origem)."""
        row = item.row
        if row.intercepted:  # pausado nunca fica escondido pelo filtro
            return True
        if not row.matches or (self.only_focused.get_active() and not row.focused):
            return False
        text = self.search.get_text().strip().lower()
        needle = "" if text.startswith("~") else text  # "~..." já foi avaliado pelo motor
        return needle in item.searchable()

    def _visible(self, item: RowItem) -> bool:
        if item.row.intercepted:
            return True
        origin = self.selected_node()
        return self._matches(item) and (origin is None or self._within(item, origin))

    def _within(self, item: RowItem, origin: Node) -> bool:
        node = self._leaves.get(item.row.id)
        while node is not None and node is not origin:
            node = node.parent
        return node is origin

    def _queue_refilter(self) -> None:
        """Refiltra uma vez só, mesmo que muitas linhas mudem de uma vez."""

        def refilter() -> None:
            self._refilter_queued = False
            self.filter.changed(Gtk.FilterChange.DIFFERENT)
            self.tree_filter.changed(Gtk.FilterChange.DIFFERENT)
            self._show_page()

        if not self._refilter_queued:
            self._refilter_queued = True
            GLib.idle_add(refilter)

    def _queue_tree_refilter(self) -> None:
        def refilter() -> bool:
            self._tree_refilter_queued = False
            self.tree_filter.changed(Gtk.FilterChange.LESS_STRICT)
            return GLib.SOURCE_REMOVE

        if not self._tree_refilter_queued:
            self._tree_refilter_queued = True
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

    def engine_expression(self) -> str:
        """A expressão "~..." deste navegador (o motor só guarda uma por vez)."""
        return self._engine_filter

    def _on_origin_changed(self) -> None:
        if self.selected_node() is None:
            self.all_origins.select_row(self.all_origins.get_row_at_index(0))
        else:
            self.all_origins.unselect_all()
        self.filter.changed(Gtk.FilterChange.DIFFERENT)
        self._show_situational_columns()
        self._show_page()
        self._on_selection()

    def _clear_origin(self) -> None:
        self.tree_selection.set_selected(Gtk.INVALID_LIST_POSITION)

    # --- menu de contexto ---------------------------------------------------

    def _context_popover(
        self, parent: Gtk.Widget, menu: Gio.MenuModel | None
    ) -> Gtk.PopoverMenu | None:
        if menu is None:
            return None
        popover = Gtk.PopoverMenu(menu_model=menu, has_arrow=False, halign=Gtk.Align.START)
        popover.set_parent(parent)
        parent.connect("destroy", lambda _parent: popover.unparent())
        return popover

    @staticmethod
    def _open_by_key(view: Gtk.Widget, open_menu: Callable[[], None]) -> None:
        """Shift+F10 e a tecla Menu abrem o menu de contexto, como o clique direito."""

        def run(_widget: Gtk.Widget, _args: object) -> bool:
            open_menu()
            return True

        keys = Gtk.ShortcutController()
        keys.add_shortcut(
            Gtk.Shortcut(
                trigger=Gtk.ShortcutTrigger.parse_string("<Shift>F10|Menu"),
                action=Gtk.CallbackAction.new(run),
            )
        )
        view.add_controller(keys)

    def _focus_point(self, view: Gtk.Widget) -> tuple[Gtk.Widget, float, float]:
        """Onde abrir o menu pelo teclado: embaixo da linha com o foco (ou no topo da lista)."""
        root = view.get_root()
        focus = root.get_focus() if isinstance(root, Gtk.Window) else None
        found, bounds = focus.compute_bounds(view) if focus else (False, None)
        if found and bounds is not None:
            return view, bounds.get_x() + 24, bounds.get_y() + bounds.get_height()
        return view, 24, 24

    def _open_row_menu(self) -> None:
        rows = self.selected_rows()
        if rows:
            self._popup(self.flow_popover, *self._focus_point(self.list))

    def _open_origin_menu(self) -> None:
        if self.selected_node() is not None:
            self.selection.unselect_all()
            self._popup(self.origin_popover, *self._focus_point(self.tree))

    @staticmethod
    def _popup(popover: Gtk.PopoverMenu | None, widget: Gtk.Widget, x: float, y: float) -> None:
        """Abre o menu no ponto do clique (dado dentro de `widget`)."""
        parent = popover.get_parent() if popover else None
        if popover is None or parent is None:
            return
        point = widget.translate_coordinates(parent, x, y)
        place = Gdk.Rectangle()
        place.x, place.y = (int(value) for value in point[-2:]) if point else (0, 0)
        place.width = place.height = 1
        popover.set_pointing_to(place)
        popover.popup()

    def _on_row_menu(self, item: GObject.Object, widget: Gtk.Widget, x: float, y: float) -> None:
        """Clique direito numa requisição: ela passa a ser a selecionada, como no Charles
        (a não ser que já faça parte da seleção, para as ações em lote)."""
        for position in range(self.selection.get_n_items()):
            if self.selection.get_item(position) is item:
                if not self.selection.is_selected(position):
                    self.selection.select_item(position, True)
                self._popup(self.flow_popover, widget, x, y)
                return

    def _on_origin_menu(self, node: GObject.Object, widget: Gtk.Widget, x: float, y: float) -> None:
        """Clique direito numa origem: o menu age sobre ela, não sobre uma requisição."""
        position = self._tree_position(node) if isinstance(node, Node) else None
        if position is None:
            return
        self.selection.unselect_all()
        self.tree_selection.set_selected(position)
        self._popup(self.origin_popover, widget, x, y)

    def origin_url(self, node: Node) -> str:
        """A URL de uma origem: o host e, numa pasta, o caminho com "/*" (tudo embaixo dela).

        "" para o grupo "Outros hosts", que não é um host só.
        """
        names: list[str] = []
        current: Node | None = node
        while current is not None and current.parent is not None:
            if (
                current.parent is self._root
                and current.name == OTHER_HOSTS
                and self.has_focus_rules
            ):
                break
            names.append(current.name)
            current = current.parent
        if not names:
            return ""
        host, *folders = reversed(names)
        return f"{host}/{'/'.join(folders)}/*" if folders else host

    def reveal_origin(self) -> None:
        """Escolhe na barra lateral a pasta da requisição atual, abrindo as de cima."""
        row = self.current()
        if row is None:
            return
        self.tree_filter.changed(Gtk.FilterChange.LESS_STRICT)
        lineage: list[Node] = []
        node = self._leaves[row.id].parent
        while node is not None and node.parent is not None:
            lineage.append(node)
            node = node.parent
        for depth, folder in enumerate(reversed(lineage), start=1):
            position = self._tree_position(folder)
            if position is None:
                return
            if depth < len(lineage):
                tree_row = self.tree_model.get_row(position)
                if tree_row is not None:
                    tree_row.set_expanded(True)
            else:
                self.tree_selection.set_selected(position)
                self.tree.scroll_to(position, Gtk.ListScrollFlags.NONE, None)
        self.select(row.id)

    def scope(self) -> Node:
        """A origem escolhida ou, sem nenhuma, a sessão inteira."""
        return self.selected_node() or self._root

    def paused_count(self) -> int:
        return self._root.paused

    def next_paused(self, after: str = "") -> str:
        """Id da próxima requisição pausada depois de `after` (dá a volta); "" se não há."""
        paused = [flow_id for flow_id, item in self.items.items() if item.row.intercepted]
        later = paused[paused.index(after) + 1 :] if after in paused else []
        return (later or paused or [""])[0]

    def selected_node(self) -> Node | None:
        """A origem escolhida na barra lateral (None quando valem todas)."""
        row = self.tree_selection.get_selected_item()
        node = row.get_item() if isinstance(row, Gtk.TreeListRow) else None
        return node if isinstance(node, Node) else None

    def selected_rows(self) -> list[FlowRow]:
        """As requisições marcadas na lista."""
        chosen = self.selection.get_selection()
        return self._rows_at(chosen.get_nth(index) for index in range(chosen.get_size()))

    def current(self) -> FlowRow | None:
        """A requisição a detalhar: a única marcada na lista."""
        rows = self.selected_rows()
        return rows[0] if len(rows) == 1 else None

    def visible_rows(self) -> list[FlowRow]:
        return self._rows_at(range(self.selection.get_n_items()))

    def _rows_at(self, positions: Iterable[int]) -> list[FlowRow]:
        items = (self.selection.get_item(position) for position in positions)
        return [item.row for item in items if isinstance(item, RowItem)]

    def select(self, flow_id: str) -> None:
        """Seleciona a requisição na lista, saindo da origem escolhida se ela a esconder."""
        item = self.items[flow_id]
        origin = self.selected_node()
        if origin is not None and not self._within(item, origin):
            self._clear_origin()
        self.filter.changed(Gtk.FilterChange.LESS_STRICT)
        for position in range(self.selection.get_n_items()):
            if self.selection.get_item(position) is item:
                self.selection.select_item(position, True)
                self.list.scroll_to(position, None, Gtk.ListScrollFlags.NONE, None)
                return

    def _tree_position(self, node: Node) -> int | None:
        for position in range(self.tree_model.get_n_items()):
            tree_row = self.tree_model.get_row(position)
            if tree_row is not None and tree_row.get_item() is node:
                return position
        return None
