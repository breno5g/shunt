"""Ações sobre a requisição ou as requisições selecionadas (o menu "⋮" da janela)."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

from ..core.location import Location, location_of_url  # noqa: E402
from ..core.settings import Breakpoint, LocalMap, RemoteMap, Settings  # noqa: E402
from ..i18n import tr  # noqa: E402
from ..proxy import gist, validate  # noqa: E402
from ..proxy.engine import FlowRow, Side  # noqa: E402
from .forms import form_dialog, scrolled, text_view  # noqa: E402
from .settings_dialog import open_settings  # noqa: E402

if TYPE_CHECKING:
    from .window import Window

Action = tuple[str, str, Callable[[], None]]
MenuEntry = str | tuple[str, tuple[str, ...]]
"""Um nome de ação é um item; (rótulo, nomes) é um submenu."""


@dataclass(frozen=True)
class Rule:
    """Regra ligada e desligada pelo menu para a URL ou o host em mãos.

    O item do menu mostra se a regra já existe; clicar de novo a remove.
    """

    label: str
    name: str
    host_only: bool
    section: str
    """Campo de Settings onde fica a lista."""
    field: str
    """A lista de localizações (ou de breakpoints) dentro dele."""
    turns_on: bool
    """Ligar a ferramenta ao adicionar (Breakpoints e Block List)."""
    on: str
    off: str


RULES = (
    Rule(
        tr("Breakpoint nesta URL"),
        "break-here",
        False,
        "breakpoints",
        "items",
        True,
        tr("Breakpoint em {target}"),
        tr("Breakpoint removido de {target}"),
    ),
    Rule(
        tr("Focar este host"),
        "focus-host",
        True,
        "view",
        "focused",
        False,
        tr("{target} em foco"),
        tr("{target} saiu de foco"),
    ),
    Rule(
        tr("Não gravar"),
        "ignore-host",
        True,
        "recording",
        "ignore",
        False,
        tr("{target} não será mais gravado"),
        tr("{target} volta a ser gravado"),
    ),
    Rule(
        tr("Não interceptar SSL"),
        "ssl-exclude",
        True,
        "ssl",
        "exclude",
        False,
        tr("SSL de {target} não será interceptado nas próximas conexões"),
        tr("SSL de {target} volta a ser interceptado nas próximas conexões"),
    ),
    Rule(
        tr("Bloquear"),
        "block-host",
        True,
        "block_list",
        "locations",
        True,
        tr("{target} bloqueado"),
        tr("{target} desbloqueado"),
    ),
)
HOST_SUBMENU: MenuEntry = (tr("Este host"), ("ignore-host", "ssl-exclude", "block-host"))
MAP_SUBMENU: MenuEntry = (tr("Mapear"), ("map-remote-here", "map-local-here"))
# O clique direito numa requisição (e o botão "⋮" do detalhe): o mais usado no primeiro
# nível, o resto em submenus. Cada tupla de fora é uma seção.
FLOW_MENU: tuple[tuple[MenuEntry, ...], ...] = (
    ("replay", "repeat"),
    ("break-here", "focus-host", HOST_SUBMENU, MAP_SUBMENU),
    (
        (tr("Copiar"), ("copy-url", "copy-curl", "copy-request", "copy-response", "copy-flows")),
        (tr("Salvar"), ("save-body", "save-request-body", "save-websocket", "save-all-bodies")),
        (tr("Mais"), ("reveal", "decode-base64", "validate", "publish-gist", "terminate")),
    ),
    ("compare", "paste-flows", "remove-selected", "clear-others"),
)
# O clique direito numa origem: só o que vale para um host ou uma pasta.
ORIGIN_MENU: tuple[tuple[MenuEntry, ...], ...] = (
    ("break-here", "focus-host", HOST_SUBMENU, MAP_SUBMENU),
)
FOR_ORIGIN = frozenset(("map-remote-here", "map-local-here", *(rule.name for rule in RULES)))
"""Ações que valem para a requisição aberta ou, sem ela, para a origem escolhida."""


def build_menu(layout: tuple[tuple[MenuEntry, ...], ...], labels: dict[str, str]) -> Gio.Menu:
    """O menu de `layout`, com as ações da janela ("win.<nome>") e os rótulos dados."""
    menu = Gio.Menu()
    for entries in layout:
        section = Gio.Menu()
        for entry in entries:
            if isinstance(entry, str):
                section.append(labels[entry], f"win.{entry}")
            else:
                title, names = entry
                section.append_submenu(title, build_menu((names,), labels))
        menu.append_section(None, section)
    return menu


def _where(item: object) -> Location:
    return item.location if isinstance(item, Breakpoint) else item  # type: ignore[return-value]


def _same(first: Location, second: Location) -> bool:
    """A mesma localização, ligada ou não."""
    return replace(first, enabled=True) == replace(second, enabled=True)


class FlowActions:
    def __init__(self, window: Window) -> None:
        self.window = window
        self.copied_flows: set[str] = set()

    def simple(self) -> tuple[Action, ...]:
        """As ações sem estado (as regras, com estado, estão em RULES)."""
        return (
            (tr("Reenviar"), "replay", self.window.replay),
            (tr("Repetir N vezes…"), "repeat", self.open_repeat),
            ("URL", "copy-url", self.copy_url),
            (tr("Como cURL"), "copy-curl", self.copy_curl),
            (tr("Requisição"), "copy-request", lambda: self._copy_editor("request")),
            (tr("Resposta"), "copy-response", lambda: self._copy_editor("response")),
            (tr("Requisições selecionadas"), "copy-flows", self.copy_flows),
            (tr("Corpo da resposta…"), "save-body", lambda: self.save_body("response")),
            (tr("Corpo da requisição…"), "save-request-body", lambda: self.save_body("request")),
            (tr("Mensagens WebSocket…"), "save-websocket", self.save_websocket),
            (tr("Corpos das selecionadas…"), "save-all-bodies", self.save_all_bodies),
            (tr("Map Remote a partir daqui…"), "map-remote-here", self.map_remote_here),
            (tr("Map Local a partir daqui…"), "map-local-here", self.map_local_here),
            (tr("Mostrar a origem na barra lateral"), "reveal", self.reveal),
            (tr("Decodificar Base64 da seleção"), "decode-base64", self.decode_base64),
            (tr("Validar resposta (W3C)…"), "validate", self.validate),
            (tr("Publicar como Gist…"), "publish-gist", self.publish_gist),
            (tr("Encerrar a conexão"), "terminate", self.terminate),
            (tr("Comparar as duas selecionadas"), "compare", self.compare),
            (tr("Colar nesta sessão"), "paste-flows", self.paste_flows),
            (tr("Remover selecionadas"), "remove-selected", self.remove_selected),
            (tr("Remover as outras"), "clear-others", self.clear_others),
        )

    def labels(self) -> dict[str, str]:
        return {name: label for label, name, _handler in self.simple()} | {
            rule.name: rule.label for rule in RULES
        }

    def availability(self, one: bool, origin: bool, selected: int) -> dict[str, bool]:
        """Quais ações valem agora: `one` é uma requisição aberta, `origin` uma origem
        escolhida sem requisição, `selected` quantas estão marcadas na lista."""
        states = {name: one for _label, name, _handler in self.simple()}
        states |= {name: one or origin for name in FOR_ORIGIN}
        states |= {
            "compare": selected == 2,
            "save-all-bodies": selected > 0,
            "copy-flows": selected > 0,
            "paste-flows": bool(self.copied_flows),
            "remove-selected": selected > 0,
            "clear-others": selected > 0,
        }
        return states

    # --- regras ---------------------------------------------------------------------

    def _rule(self, name: str) -> Rule:
        return next(rule for rule in RULES if rule.name == name)

    def _rule_items(self, rule: Rule, settings: Settings) -> tuple[object, ...]:
        return getattr(getattr(settings, rule.section), rule.field)

    def rule_is_on(self, name: str) -> bool:
        """A regra já existe para a requisição aberta (ou a origem escolhida)."""
        rule = self._rule(name)
        location = self._location(rule.host_only)
        items = self._rule_items(rule, self.window.settings)
        return location is not None and any(_same(_where(item), location) for item in items)

    def toggle_rule(self, name: str) -> None:
        """Cria a regra para a requisição (ou origem) em mãos, ou a remove se já existe."""
        rule = self._rule(name)
        location = self._location(rule.host_only)
        if location is None:
            return
        items = self._rule_items(rule, self.window.settings)
        kept = tuple(item for item in items if not _same(_where(item), location))
        adding = len(kept) == len(items)
        changes: dict[str, object] = {rule.field: kept}
        if adding:
            added = (
                Breakpoint(location, request=True, response=True)
                if rule.section == "breakpoints"
                else location
            )
            changes[rule.field] = (*kept, added)
            if rule.turns_on:
                changes["enabled"] = True
        target = location.host if rule.host_only else str(location)

        def change(settings: Settings) -> Settings:
            section = replace(getattr(settings, rule.section), **changes)
            return replace(settings, **{rule.section: section})

        self._change(change, (rule.on if adding else rule.off).format(target=target))

    def sync_rule_states(self) -> None:
        """Marca no menu as regras que já existem para o que está em mãos."""
        if not self.window.sessions:
            return
        for rule in RULES:
            action = self.window.lookup_action(rule.name)
            if isinstance(action, Gio.SimpleAction):
                action.set_state(GLib.Variant.new_boolean(self.rule_is_on(rule.name)))

    # --- apoio ----------------------------------------------------------------

    def _row(self) -> FlowRow | None:
        return self.window.browser.current()

    def _selected_ids(self) -> set[str]:
        return {row.id for row in self.window.browser.selected_rows()}

    def _show_text(self, title: str, text: str) -> None:
        view = text_view(editable=False)
        view.get_buffer().set_text(text)
        form_dialog(self.window, title, scrolled(view), "", lambda: None)

    def _confirm(self, heading: str, body: str, action: str, then: Callable[[], object]) -> None:
        dialog = Adw.AlertDialog(heading=heading, body=body)
        dialog.add_response("cancel", tr("Cancelar"))
        dialog.add_response("go", action)
        dialog.set_response_appearance("go", Adw.ResponseAppearance.SUGGESTED)
        dialog.connect("response", lambda _d, response: then() if response == "go" else None)
        dialog.present(self.window)

    # --- copiar, salvar, repetir -------------------------------------------------

    def copy_url(self) -> None:
        if row := self._row():
            self.window.copy(row.host + row.path, tr("URL copiada"))

    def copy_curl(self) -> None:
        if row := self._row():
            engine = self.window.engine
            self.window.run(
                lambda: self.window.copy(engine.curl(row.id), tr("Comando cURL copiado"))
            )

    def _copy_editor(self, side: Side) -> None:
        detail = self.window.detail
        text = detail.request.text() if side == "request" else detail.response.text()
        self.window.copy(text, tr("Copiado"))

    def save_body(self, side: Side) -> None:
        row = self._row()
        if not row:
            return
        name = PurePosixPath(row.path.partition("?")[0]).name or "corpo"

        def write(path: Path) -> None:
            path.write_bytes(self.window.engine.body(row.id, side))
            self.window.toast(tr("Corpo salvo em {name}").format(name=path.name))

        self.window.choose_file(True, name, write)

    def save_all_bodies(self) -> None:
        rows = self.window.browser.selected_rows()
        if not rows:
            return

        def write(folder: Path) -> None:
            for index, row in enumerate(rows, start=1):
                name = PurePosixPath(row.path.partition("?")[0]).name or "corpo"
                target = folder / f"{index:03d}-{name}"
                target.write_bytes(self.window.engine.body(row.id, "response"))
            self.window.toast(
                tr("{len} corpos salvos em {name}").format(len=len(rows), name=folder.name)
            )

        self.window.choose_folder(write)

    def save_websocket(self) -> None:
        messages = self.window.detail.websocket.get_buffer().props.text
        if not messages:
            self.window.toast(tr("Esta requisição não tem mensagens WebSocket"))
            return

        def write(path: Path) -> None:
            path.write_text(messages)
            self.window.toast(tr("Mensagens salvas em {name}").format(name=path.name))

        self.window.choose_file(True, "websocket.txt", write)

    def open_repeat(self) -> None:
        row = self._row()
        if not row:
            return
        text = self.window.detail.request.text()
        times = Gtk.SpinButton.new_with_range(1, 1000, 1)
        times.set_value(10)
        concurrent = Gtk.CheckButton(label=tr("Em paralelo"))
        new_session = Gtk.CheckButton(label=tr("Resultados em nova sessão"))
        delay = Gtk.SpinButton.new_with_range(0, 60_000, 50)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, halign=Gtk.Align.CENTER)
        for label, spin in ((tr("Vezes"), times), (tr("Intervalo entre envios (ms)"), delay)):
            row_box = Gtk.Box(spacing=12)
            row_box.append(Gtk.Label(label=label, xalign=0, hexpand=True))
            row_box.append(spin)
            box.append(row_box)
        for widget in (concurrent, new_session):
            box.append(widget)
        dialog = Adw.AlertDialog(
            heading=tr("Repetir requisição"),
            body=tr("Envia a requisição como está no editor."),
            extra_child=box,
        )
        dialog.add_response("cancel", tr("Cancelar"))
        dialog.add_response("send", tr("Enviar"))
        dialog.set_response_appearance("send", Adw.ResponseAppearance.SUGGESTED)

        def on_response(_dialog: Adw.AlertDialog, response: str) -> None:
            if response != "send":
                return
            count = times.get_value_as_int()
            session = self.window.new_session(tr("Repetição")) if new_session.get_active() else None
            if self.window.run(
                lambda: self.window.engine.replay(
                    row.id, text, count, concurrent.get_active(), session, delay.get_value_as_int()
                )
            ):
                self.window.toast(tr("{count} requisições enviadas").format(count=count))

        dialog.connect("response", on_response)
        dialog.present(self.window)

    def terminate(self) -> None:
        if row := self._row():
            self.window.run(lambda: self.window.engine.terminate(row.id))

    # --- seleção ------------------------------------------------------------------

    def compare(self) -> None:
        rows = self.window.browser.selected_rows()
        if len(rows) == 2:
            engine = self.window.engine
            self.window.run(
                lambda: self._show_text(tr("Comparação"), engine.diff(rows[0].id, rows[1].id))
            )

    def copy_flows(self) -> None:
        self.copied_flows = self._selected_ids()
        self.window.toast(tr("{len} requisições copiadas").format(len=len(self.copied_flows)))
        self.window.refresh_detail(keep_edits=True)

    def paste_flows(self) -> None:
        window = self.window
        session = window.current_session()
        window.run(
            lambda: window.toast(
                tr("{copy_to_session} requisições coladas").format(
                    copy_to_session=window.engine.copy_to_session(self.copied_flows, session)
                )
            )
        )

    def remove_selected(self) -> None:
        flow_ids = self._selected_ids()
        if flow_ids:
            self.window.run(lambda: self.window.engine.remove(flow_ids))

    def clear_others(self) -> None:
        selected = self._selected_ids()
        others = self.window.browser.items.keys() - selected
        if selected:
            self.window.run(lambda: self.window.engine.remove(others))

    def reveal(self) -> None:
        self.window.browser.reveal_origin()

    # --- regras a partir da requisição ---------------------------------------------

    def _location(self, host_only: bool) -> Location | None:
        """Onde a ação vale: a requisição selecionada ou, sem ela, a origem escolhida."""
        browser = self.window.browser
        row, origin = self._row(), browser.selected_node()
        if row:
            url = row.host + row.path.partition("?")[0]
        else:
            url = browser.origin_url(origin) if origin else ""
        if not url:
            return None
        if host_only:
            return Location(host=urlsplit(url).hostname or "")
        return location_of_url(url)

    def _change(self, change: Callable[[Settings], Settings], message: str) -> None:
        self.window.toast(self.window.apply_settings(change(self.window.settings)) or message)

    def map_remote_here(self) -> None:
        if location := self._location(host_only=False):
            settings = self.window.settings
            items = (*settings.map_remote.items, RemoteMap(source=location))
            draft = replace(settings, map_remote=replace(settings.map_remote, items=items))
            open_settings(self.window, draft, self.window.apply_settings, page="map_remote")

    def map_local_here(self) -> None:
        if location := self._location(host_only=False):
            settings = self.window.settings
            items = (*settings.map_local.items, LocalMap(source=location))
            draft = replace(settings, map_local=replace(settings.map_local, items=items))
            open_settings(self.window, draft, self.window.apply_settings, page="map_local")

    # --- ferramentas ----------------------------------------------------------------

    def decode_base64(self) -> None:
        detail = self.window.detail
        editor = (
            detail.response
            if detail.stack.get_visible_child_name() == "response"
            else detail.request
        )
        bounds = editor.buffer.get_selection_bounds()
        if not bounds:
            self.window.toast(tr("Selecione o trecho em Base64 no editor"))
            return
        selected = editor.buffer.get_text(bounds[0], bounds[1], False)
        try:
            padded = selected.strip() + "=" * (-len(selected.strip()) % 4)
            decoded = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
        except (binascii.Error, ValueError):
            self.window.toast(tr("O trecho selecionado não é Base64 válido"))
            return
        self._show_text("Base64 decodificado", decoded.decode("utf-8", "replace"))

    def validate(self) -> None:
        row = self._row()
        if not row:
            return
        window = self.window

        def send() -> None:
            content = window.engine.body(row.id, "response")
            window.in_background(
                lambda: validate.validate(content, row.content_type),
                lambda messages: self._show_text(
                    tr("Validação W3C"),
                    "\n\n".join(
                        f"{m.severity} (linha {m.line or '?'}): {m.message}\n{m.extract}".strip()
                        for m in messages
                    )
                    or tr("Nenhum problema encontrado."),
                ),
            )

        self._confirm(
            tr("Validar resposta"),
            tr("O corpo desta resposta será enviado para {W3C_VALIDATOR}.").format(
                W3C_VALIDATOR=validate.W3C_VALIDATOR
            ),
            tr("Enviar e validar"),
            lambda: window.run(send),
        )

    def publish_gist(self) -> None:
        row = self._row()
        if not row:
            return
        window = self.window
        files = {
            "requisicao.txt": window.detail.request.text(),
            "resposta.txt": window.detail.response.text(),
        }

        def published(url: str) -> None:
            window.copy(url, tr("Gist publicado; endereço copiado: {url}").format(url=url))

        self._confirm(
            tr("Publicar como Gist"),
            tr(
                "A requisição e a resposta, como estão nos editores, serão publicadas num "
                "Gist secreto da sua conta do GitHub (pelo comando gh). Confira se não há "
                "segredos nelas."
            ),
            tr("Publicar"),
            lambda: window.in_background(
                lambda: gist.publish(files, f"{row.method} {row.host}{row.path}"), published
            ),
        )
