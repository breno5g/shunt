"""Painel de detalhes de uma requisição: visão geral, editores, visualização, notas."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import replace

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, GLib, Gtk, Pango  # noqa: E402

from ..core import http_text  # noqa: E402
from ..core.amf import amf_tree  # noqa: E402
from ..core.body_tree import body_tree  # noqa: E402
from ..core.http_text import MessageText, Pair  # noqa: E402
from ..i18n import tr  # noqa: E402
from ..proxy.engine import FlowDetail, Side  # noqa: E402
from .chart import TimelineChart  # noqa: E402
from .dots import Dots  # noqa: E402
from .forms import scrolled, text_view  # noqa: E402
from .ruler import TimingRuler  # noqa: E402
from .tree_view import BodyTreeView  # noqa: E402

TREE_VIEW = "árvore (JSON/XML/AMF)"
# shortcut: a árvore AMF é montada na thread da interface (uns 0,5 s por MB); acima
# disto fica só o aviso. Montar em segundo plano se pacotes grandes aparecerem de verdade.
MAX_AMF_TREE_BYTES = 1_000_000
PartReader = Callable[[MessageText], list[Pair]]
PartWriter = Callable[[MessageText, list[Pair]], MessageText]


def _with_headers(message: MessageText, pairs: list[Pair]) -> MessageText:
    return MessageText(message.first_line, tuple(pairs), message.body)


HEADERS_PART: tuple[str, str, PartReader, PartWriter] = (
    "headers",
    tr("Cabeçalhos"),
    lambda message: list(message.headers),
    _with_headers,
)
REQUEST_PARTS = (
    HEADERS_PART,
    ("query", tr("Query"), http_text.query_pairs, http_text.with_query),
    ("cookies", tr("Cookies"), http_text.cookie_pairs, http_text.with_cookies),
    ("form", tr("Formulário"), http_text.form_pairs, http_text.with_form),
)


class PairTable(Gtk.Box):
    """Tabela editável de pares nome/valor; chama `on_change` a cada edição."""

    def __init__(self, on_change: Callable[[list[Pair]], None]) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_top=6)
        self._on_change = on_change
        self._loading = False
        self._entries: list[tuple[Gtk.Entry, Gtk.Entry]] = []
        self._rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        add = Gtk.Button(label=tr("Adicionar"), halign=Gtk.Align.START, margin_start=6)
        add.connect("clicked", lambda _b: self._add_row("", "", notify=True))
        self.append(scrolled(self._rows))
        self.append(add)

    def set_pairs(self, pairs: list[Pair]) -> None:
        self._loading = True
        self._rows.remove_all()
        self._entries.clear()
        for name, value in pairs:
            self._add_row(name, value, notify=False)
        self._loading = False

    def pairs(self) -> list[Pair]:
        return [
            (name.get_text(), value.get_text()) for name, value in self._entries if name.get_text()
        ]

    def _changed(self, *_: object) -> None:
        if not self._loading:
            self._on_change(self.pairs())

    def _add_row(self, name: str, value: str, notify: bool) -> None:
        box = Gtk.Box(spacing=6, margin_top=2, margin_bottom=2, margin_start=6, margin_end=6)
        name_entry = Gtk.Entry(text=name, placeholder_text=tr("nome"), width_chars=24)
        value_entry = Gtk.Entry(text=value, placeholder_text=tr("valor"), hexpand=True)
        remove = Gtk.Button(icon_name="user-trash-symbolic", css_classes=["flat"])
        entries = (name_entry, value_entry)
        self._entries.append(entries)
        for widget in (name_entry, value_entry, remove):
            box.append(widget)
        self._rows.append(box)
        name_entry.connect("changed", self._changed)
        value_entry.connect("changed", self._changed)

        def on_remove(_button: Gtk.Button) -> None:
            self._entries.remove(entries)
            row = box.get_parent()
            if row is not None:
                self._rows.remove(row)
            self._changed()

        remove.connect("clicked", on_remove)
        if notify:
            name_entry.grab_focus()


class PropertySheet(Gtk.Grid):
    """Ficha de propriedades: cada linha "rótulo  valor" do texto vira um par alinhado.

    O motor e os resumos entregam texto em colunas (rótulo, dois ou mais espaços, valor);
    aqui ele é mostrado como ficha, com o rótulo secundário e o valor selecionável.
    """

    def __init__(self) -> None:
        super().__init__(
            column_spacing=18,
            row_spacing=6,
            margin_top=12,
            margin_bottom=12,
            margin_start=12,
            margin_end=12,
            valign=Gtk.Align.START,
        )
        self.text = ""

    def set_text(self, text: str) -> None:
        self.text = text
        while (child := self.get_first_child()) is not None:
            self.remove(child)
        for row, line in enumerate(text.splitlines()):
            parts = re.split(r" {2,}", line.strip(), maxsplit=1)
            labelled = len(parts) == 2
            if labelled:
                name = Gtk.Label(label=parts[0], xalign=0, yalign=0, css_classes=["gt-secondary"])
                self.attach(name, 0, row, 1, 1)
            # Selecionável com o mouse, mas fora do Tab: com foco, cada valor era uma parada.
            value = Gtk.Label(
                label=parts[-1],
                xalign=0,
                hexpand=True,
                selectable=True,
                focusable=False,
                wrap=True,
                wrap_mode=Pango.WrapMode.WORD_CHAR,
            )
            # Linha sem rótulo ("12 requisições selecionadas") ocupa as duas colunas.
            self.attach(value, 1 if labelled else 0, row, 1 if labelled else 2, 1)


# A message editor's tabs and its "⋮" all fit from this width (five tabs, in Portuguese too);
# below it, the tabs past the first two move into the menu.
TABS_FIT = 470


def compact_tabs(stack: Gtk.Stack) -> tuple[Gtk.StackSwitcher, Gtk.ScrolledWindow]:
    """Abas da largura do próprio texto, que rolam de lado em vez de alargar o painel.

    Com o padrão do GTK (todas iguais, 100 px no mínimo) as abas ditavam a largura mínima
    do detalhe, e a janela não cabia na tela. Devolve o seletor e a caixa que o contém.
    """
    switcher = Gtk.StackSwitcher(stack=stack, halign=Gtk.Align.START, css_classes=["gt-tabs"])
    layout = switcher.get_layout_manager()
    if isinstance(layout, Gtk.BoxLayout):
        layout.set_homogeneous(False)
    box = Gtk.ScrolledWindow(child=switcher, hexpand=True)
    box.set_policy(Gtk.PolicyType.EXTERNAL, Gtk.PolicyType.NEVER)
    return switcher, box


class MessageEditor(Gtk.Box):
    """Editor de uma mensagem: texto bruto, mais tabelas que editam partes dele."""

    def __init__(
        self,
        parts: tuple[tuple[str, str, PartReader, PartWriter], ...],
        toast: Callable[[str], None],
        on_edit_body: Callable[[MessageEditor], None],
    ) -> None:
        """`on_edit_body` abre o editor estruturado de corpos binários (AMF, Protobuf)."""
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        self._toast = toast
        self.body_override: bytes | None = None
        """Corpo binário editado: vai no lugar do original ao continuar ou reenviar."""
        self._parts = {name: (read, write) for name, _, read, write in parts}
        self._tables: dict[str, PairTable] = {}
        self.moved_tabs: list[Gtk.Button] = []
        """The menu's entries for the tabs that don't fit a narrow card (see _overflow_tabs)."""
        self.view = text_view()
        self.buffer = self.view.get_buffer()
        self.stack = Gtk.Stack()
        self.stack.add_titled(scrolled(self.view), "raw", tr("Bruto"))
        for name, title, _, _ in parts:
            self._tables[name] = PairTable(lambda pairs, part=name: self._write_part(part, pairs))
            self.stack.add_titled(self._tables[name], name, title)
        self.stack.connect("notify::visible-child-name", lambda *_: self._load_table())
        # As ferramentas do corpo ficam num menu: na bancada, ao lado das abas, os dois botões
        # espremiam as abas até sumirem.
        tools = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        menu = Gtk.Popover(child=tools)
        for label, tip, handler in (
            (tr("Formatar JSON"), tr("Reindenta o corpo"), lambda _b: self._format_json()),
            (
                tr("Editar corpo…"),
                tr("Edita corpos binários AMF ou Protobuf por campo"),
                lambda _b: on_edit_body(self),
            ),
        ):
            button = Gtk.Button(label=label, tooltip_text=tip, css_classes=["flat"])
            button.connect("clicked", handler)
            button.connect("clicked", lambda _b: menu.popdown())
            tools.append(button)
        switcher, strip = compact_tabs(self.stack)
        bar = Gtk.Box(spacing=8, margin_start=6, margin_end=6)
        bar.append(strip)
        bar.append(
            Gtk.MenuButton(
                icon_name="view-more-symbolic",
                popover=menu,
                css_classes=["flat"],
                tooltip_text=tr("Ferramentas do corpo"),
            )
        )
        self.append(self._overflow_tabs(bar, switcher, tools, menu, parts))
        self.append(self.stack)

    def _overflow_tabs(
        self,
        bar: Gtk.Widget,
        switcher: Gtk.StackSwitcher,
        tools: Gtk.Box,
        menu: Gtk.Popover,
        parts: tuple[tuple[str, str, PartReader, PartWriter], ...],
    ) -> Adw.BreakpointBin:
        """Num card estreito (a bancada lado a lado), as abas além das duas primeiras vão para
        o menu "⋮": na faixa, a última ficava cortada pela metade, sem sinal de que havia mais."""
        narrow = Adw.Breakpoint.new(Adw.BreakpointCondition.parse(f"max-width: {TABS_FIT}sp"))
        tabs: list[Gtk.Widget] = []
        child = switcher.get_first_child()
        while child is not None:
            tabs.append(child)
            child = child.get_next_sibling()
        moved = [(name, title) for name, title, _, _ in parts][1:]  # Raw and the first part stay
        anchor: Gtk.Widget | None = None  # inserting after None puts it first in the menu
        for tab, (name, title) in zip(tabs[2:], moved, strict=True):
            item = Gtk.Button(label=title, css_classes=["flat"], visible=False)
            self.moved_tabs.append(item)
            item.connect("clicked", lambda _b, name=name: self.stack.set_visible_child_name(name))
            item.connect("clicked", lambda _b: menu.popdown())
            tools.insert_child_after(item, anchor)
            anchor = item
            narrow.add_setter(tab, "visible", False)
            narrow.add_setter(item, "visible", True)
        if anchor is not None:
            separator = Gtk.Separator(visible=False)
            tools.insert_child_after(separator, anchor)
            narrow.add_setter(separator, "visible", True)
        fits = Adw.BreakpointBin(child=bar, width_request=120, height_request=34)
        fits.add_breakpoint(narrow)
        return fits

    def text(self) -> str:
        return self.buffer.props.text

    def set_text(self, text: str) -> None:
        self.buffer.set_text(text)
        self.buffer.set_modified(False)
        self.body_override = None
        self._load_table()

    def content_type(self) -> str:
        try:
            return http_text.parse(self.text()).header("Content-Type")
        except ValueError:
            return ""

    def set_body_override(self, body: bytes) -> None:
        """Guarda o corpo binário editado e mostra no texto bruto que ele vai substituir o atual."""
        marker = tr(
            "<corpo binário editado: {len} bytes; vai assim ao continuar ou reenviar>"
        ).format(len=len(body))
        if self._edit(lambda message: replace(message, body=marker)):
            self.body_override = body

    def _edit(self, change: Callable[[MessageText], MessageText]) -> bool:
        try:
            changed = change(http_text.parse(self.text())).render()
        except ValueError as error:
            self._toast(str(error))
            return False
        if changed != self.text():
            self.buffer.set_text(changed)  # set_text marca o buffer como modificado
        return True

    def _write_part(self, part: str, pairs: list[Pair]) -> None:
        self._edit(lambda message: self._parts[part][1](message, pairs))

    def _format_json(self) -> None:
        if self._edit(http_text.with_pretty_json):
            self.stack.set_visible_child_name("raw")

    def _load_table(self) -> None:
        part = self.stack.get_visible_child_name()
        if part not in self._parts or not self.text():
            return
        try:
            self._tables[part].set_pairs(self._parts[part][0](http_text.parse(self.text())))
        except ValueError as error:
            self._toast(
                tr("Corrija o texto bruto antes de usar a tabela: {error}").format(error=error)
            )
            self.stack.set_visible_child_name("raw")


def _summary(text: str) -> str:
    """O resumo de uma mensagem no alto do seu card: "7 cabeçalhos · 312 bytes"."""
    if not text.strip():
        return ""
    message = http_text.parse(text)
    headers = len(message.headers)
    parts = [tr("1 cabeçalho") if headers == 1 else tr("{n} cabeçalhos").format(n=headers)]
    size = len(message.body.encode())
    parts.append(GLib.format_size(size) if size else tr("sem corpo"))
    return " · ".join(parts)


class DetailPanel(Gtk.Box):
    """Abas de detalhe. `on_view_changed` pede uma nova leitura; `on_save_notes` grava a nota."""

    def __init__(
        self,
        view_names: list[str],
        on_view_changed: Callable[[], None],
        on_save_notes: Callable[[str], None],
        toast: Callable[[str], None],
        on_edit_body: Callable[[MessageEditor], None] = lambda editor: None,
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        self.focused_side: Side = "response"
        # A árvore é feita aqui na interface; os outros formatos vêm do motor.
        self._view_names = [*view_names[:1], TREE_VIEW, *view_names[1:]]
        self.tree = BodyTreeView()
        self.overview = PropertySheet()
        self.request = MessageEditor(REQUEST_PARTS, toast, on_edit_body)
        self.response = MessageEditor((HEADERS_PART,), toast, on_edit_body)
        self.pretty = text_view(editable=False)
        self.picture = Gtk.Picture(can_shrink=True, vexpand=True)
        self.websocket = text_view(editable=False)
        self.notes = text_view()

        self.side_dropdown = Gtk.DropDown.new_from_strings([tr("Resposta"), tr("Requisição")])
        self.view_dropdown = Gtk.DropDown.new_from_strings(self._view_names)
        pretty_controls = Gtk.Box(spacing=6, margin_start=6, margin_end=6, margin_bottom=6)
        for dropdown in (self.side_dropdown, self.view_dropdown):
            dropdown.connect("notify::selected", lambda *_: on_view_changed())
            pretty_controls.append(dropdown)
        self.pretty_stack = Gtk.Stack()
        self.pretty_stack.add_named(scrolled(self.pretty), "text")
        self.pretty_stack.add_named(self.picture, "image")
        self.pretty_stack.add_named(self.tree, "tree")
        pretty_page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        pretty_page.append(pretty_controls)
        pretty_page.append(self.pretty_stack)

        save_notes = Gtk.Button(label=tr("Salvar nota"), halign=Gtk.Align.END, margin_end=6)
        save_notes.connect("clicked", lambda _b: on_save_notes(self.notes.get_buffer().props.text))
        self.chart = TimelineChart()
        notes_page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_bottom=6)
        notes_page.append(scrolled(self.notes))
        notes_page.append(save_notes)

        # A bancada (Contents, como no Charles): requisição e resposta lado a lado, cada uma num
        # card com um resumo; abaixo de 1280 px a janela as empilha (window.py, breakpoint).
        self.request_meta = Gtk.Label(
            css_classes=["gt-secondary"], ellipsize=Pango.EllipsizeMode.END
        )
        self.response_meta = Gtk.Label(
            css_classes=["gt-secondary"], ellipsize=Pango.EllipsizeMode.END
        )
        self.bench = Gtk.Box(spacing=12, homogeneous=True, margin_start=12, margin_end=12)
        for title, meta, editor in (
            (tr("Requisição"), self.request_meta, self.request),
            (tr("Resposta"), self.response_meta, self.response),
        ):
            head = Gtk.Box(spacing=12, margin_start=6, margin_end=6, margin_top=6)
            head.append(
                Gtk.Label(label=title.upper(), xalign=0, hexpand=True, css_classes=["gt-caps"])
            )
            head.append(meta)
            card = Gtk.Box(
                orientation=Gtk.Orientation.VERTICAL,
                spacing=8,
                css_classes=["card", "gt-bench-card"],
            )
            card.append(head)
            card.append(editor)
            self.bench.append(card)
        self.stack = Gtk.Stack()
        for name, title, page in (
            ("overview", tr("Visão geral"), scrolled(self._build_overview())),
            ("contents", tr("Conteúdo"), self.bench),
            ("pretty", tr("Visualização"), pretty_page),
            ("websocket", "WebSocket", scrolled(self.websocket)),
            ("notes", tr("Notas"), notes_page),
            ("chart", tr("Gráfico"), scrolled(self.chart)),
        ):
            self.stack.add_titled(page, name, title)
        self.switcher, self.tabs = compact_tabs(self.stack)
        self.append(self.stack)

    def _build_overview(self) -> Gtk.Widget:
        """Dois cards: o tempo (a régua, quando há fases) e as propriedades da requisição."""
        self.ruler = TimingRuler()
        self.total_time = Dots(12, css_classes=["gt-secondary"])
        head = Gtk.Box(spacing=6)
        head.append(
            Gtk.Label(label=tr("Tempo").upper(), xalign=0, hexpand=True, css_classes=["gt-caps"])
        )
        head.append(self.total_time)
        head.append(Gtk.Label(label="ms", css_classes=["gt-secondary"]))
        self.timing_card = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL, spacing=8, css_classes=["card", "gt-panel"]
        )
        self.timing_card.append(head)
        self.timing_card.append(self.ruler)
        self.overview.set_margin_top(0)
        self.overview.set_margin_bottom(0)
        self.overview.set_margin_start(0)
        self.overview.set_margin_end(0)
        properties = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL, spacing=10, css_classes=["card", "gt-panel"]
        )
        self.properties_title = Gtk.Label(xalign=0, css_classes=["gt-caps"])
        properties.append(self.properties_title)
        properties.append(self.overview)
        page = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            spacing=12,
            margin_start=12,
            margin_end=12,
            margin_bottom=12,
        )
        page.append(self.timing_card)
        page.append(properties)
        return page

    def _show_timing(self, detail: FlowDetail | None) -> None:
        phases = detail.timing if detail else ()
        self.timing_card.set_visible(bool(phases))
        self.ruler.set_phases(phases)
        self.total_time.set_property("text", str(max((end for *_, end in phases), default=0)))

    def view(self) -> str:
        """O formato a pedir ao motor ("auto" enquanto a árvore estiver escolhida)."""
        chosen = self._view_names[self.view_dropdown.get_selected()]
        return "auto" if chosen == TREE_VIEW else chosen

    def select_view(self, name: str) -> None:
        self.view_dropdown.set_selected(self._view_names.index(name))

    def side(self) -> Side:
        return "response" if self.side_dropdown.get_selected() == 0 else "request"

    def display(self, detail: FlowDetail | None, keep_edits: bool, summary: str = "") -> None:
        """Mostra `detail` (ou o resumo de uma pasta).

        `keep_edits` preserva as edições que ainda não foram enviadas.
        """
        self.overview.set_text(detail.overview if detail else summary)
        # Sem uma requisição, a ficha é o resumo de uma origem ou da seleção.
        self.properties_title.set_label((tr("Requisição") if detail else tr("Resumo")).upper())
        self._show_timing(detail)
        self.pretty.get_buffer().set_text(detail.pretty if detail else "")
        self.websocket.get_buffer().set_text(detail.websocket if detail else "")
        # A aba WebSocket só existe para quem tem mensagens: nas outras seria sempre vazia.
        has_websocket = bool(detail and detail.websocket)
        if not has_websocket and self.stack.get_visible_child_name() == "websocket":
            self.stack.set_visible_child_name("overview")
        page = self.stack.get_child_by_name("websocket")
        if page is not None:
            self.stack.get_page(page).set_visible(has_websocket)
        for editor, text in (
            (self.request, detail.request if detail else ""),
            (self.response, detail.response if detail else ""),
        ):
            if not (keep_edits and editor.buffer.get_modified()):
                editor.set_text(text)
        self.request_meta.set_label(_summary(detail.request) if detail else "")
        self.response_meta.set_label(_summary(detail.response) if detail else "")
        notes = self.notes.get_buffer()
        if not (keep_edits and notes.get_modified()):
            notes.set_text(detail.notes if detail else "")
            notes.set_modified(False)
        self._show_image(detail.image if detail else b"")
        if detail and self._view_names[self.view_dropdown.get_selected()] == TREE_VIEW:
            self._show_tree(detail)
        if detail is None and summary:
            self.stack.set_visible_child_name("overview")

    def focus_side(self, side: Side) -> None:
        """Abre a bancada no lado que espera por você (o pausado)."""
        self.stack.set_visible_child_name("contents")
        self.focused_side = side
        (self.request if side == "request" else self.response).view.grab_focus()

    def active_editor(self) -> MessageEditor:
        """O editor em que se está trabalhando: o com o foco, senão o último aberto."""
        if self.request.view.has_focus():
            return self.request
        if self.response.view.has_focus():
            return self.response
        return self.request if self.focused_side == "request" else self.response

    def mark_sent(self) -> None:
        """A edição foi aplicada: os editores voltam a acompanhar o estado do flow."""
        self.request.buffer.set_modified(False)
        self.response.buffer.set_modified(False)

    def _show_tree(self, detail: FlowDetail) -> None:
        text = detail.response if self.side() == "response" and detail.response else detail.request
        problem = tr("O corpo não é JSON, XML nem AMF.")
        try:
            if len(detail.amf) > MAX_AMF_TREE_BYTES:
                raise ValueError(
                    tr("Pacote AMF grande demais para a árvore; use o formato hex dump.")
                )
            if detail.amf:
                tree = amf_tree(detail.amf)
            else:
                message = http_text.parse(text)
                tree = body_tree(message.body, message.header("Content-Type"))
        except ValueError as error:
            tree, problem = None, str(error)
        self.tree.set_tree(tree)
        if tree is None:
            self.pretty.get_buffer().set_text(problem)
        self.pretty_stack.set_visible_child_name("tree" if tree else "text")

    def _show_image(self, image: bytes) -> None:
        shows_response = self.side() == "response" and self.view() == "auto"
        try:
            texture = Gdk.Texture.new_from_bytes(GLib.Bytes.new(image)) if image else None
        except GLib.Error:
            texture = None  # formato que o GTK não decodifica: fica o texto
        self.picture.set_paintable(texture)
        has_image = bool(texture and shows_response)
        self.pretty_stack.set_visible_child_name("image" if has_image else "text")
