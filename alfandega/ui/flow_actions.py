"""Ações sobre a requisição ou as requisições selecionadas (o menu "⋮" da janela)."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, Gtk  # noqa: E402

from ..core.location import Location, location_of_url  # noqa: E402
from ..core.settings import Breakpoint, LocalMap, RemoteMap, Settings  # noqa: E402
from ..proxy import gist, validate  # noqa: E402
from ..proxy.engine import FlowRow, Side  # noqa: E402
from .forms import form_dialog, scrolled, text_view  # noqa: E402
from .settings_dialog import open_settings  # noqa: E402

if TYPE_CHECKING:
    from .window import Window

Action = tuple[str, str, Callable[[], None]]


class FlowActions:
    def __init__(self, window: Window) -> None:
        self.window = window
        self.copied_flows: set[str] = set()

    def sections(self) -> tuple[tuple[Action, ...], tuple[Action, ...], tuple[Action, ...]]:
        """Ações que exigem exatamente uma requisição selecionada.

        As do segundo grupo valem também para uma origem escolhida na barra lateral.
        """
        return (
            (
                ("Reenviar", "replay", self.window.replay),
                ("Repetir N vezes…", "repeat", self.open_repeat),
                ("Copiar URL", "copy-url", self.copy_url),
                ("Copiar como cURL", "copy-curl", self.copy_curl),
                ("Copiar requisição", "copy-request", lambda: self._copy_editor("request")),
                ("Copiar resposta", "copy-response", lambda: self._copy_editor("response")),
                ("Salvar corpo da resposta…", "save-body", lambda: self.save_body("response")),
                (
                    "Salvar corpo da requisição…",
                    "save-request-body",
                    lambda: self.save_body("request"),
                ),
                ("Salvar mensagens WebSocket…", "save-websocket", self.save_websocket),
                ("Encerrar a conexão", "terminate", self.terminate),
            ),
            (
                ("Breakpoint nesta URL", "break-here", self.break_here),
                ("Map Remote a partir desta URL…", "map-remote-here", self.map_remote_here),
                ("Map Local a partir desta URL…", "map-local-here", self.map_local_here),
                ("Focar este host", "focus-host", self.focus_host),
                ("Não gravar este host", "ignore-host", self.ignore_host),
                ("Não interceptar SSL deste host", "ssl-exclude", self.exclude_host_from_ssl),
                ("Bloquear este host", "block-host", self.block_host),
            ),
            (
                ("Mostrar a origem na barra lateral", "reveal", self.reveal),
                ("Decodificar Base64 da seleção", "decode-base64", self.decode_base64),
                ("Validar resposta (W3C)…", "validate", self.validate),
                ("Publicar como Gist…", "publish-gist", self.publish_gist),
            ),
        )

    def selection_section(self) -> tuple[Action, ...]:
        """Ações sobre uma ou mais requisições selecionadas."""
        return (
            ("Comparar as duas selecionadas", "compare", self.compare),
            ("Salvar corpos das selecionadas…", "save-all-bodies", self.save_all_bodies),
            ("Copiar selecionadas", "copy-flows", self.copy_flows),
            ("Colar nesta sessão", "paste-flows", self.paste_flows),
            ("Remover selecionadas", "remove-selected", self.remove_selected),
            ("Remover as outras", "clear-others", self.clear_others),
        )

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
        dialog.add_response("cancel", "Cancelar")
        dialog.add_response("go", action)
        dialog.set_response_appearance("go", Adw.ResponseAppearance.SUGGESTED)
        dialog.connect("response", lambda _d, response: then() if response == "go" else None)
        dialog.present(self.window)

    # --- copiar, salvar, repetir -------------------------------------------------

    def copy_url(self) -> None:
        if row := self._row():
            self.window.copy(row.host + row.path, "URL copiada")

    def copy_curl(self) -> None:
        if row := self._row():
            engine = self.window.engine
            self.window.run(lambda: self.window.copy(engine.curl(row.id), "Comando cURL copiado"))

    def _copy_editor(self, side: Side) -> None:
        detail = self.window.detail
        text = detail.request.text() if side == "request" else detail.response.text()
        self.window.copy(text, "Copiado")

    def save_body(self, side: Side) -> None:
        row = self._row()
        if not row:
            return
        name = PurePosixPath(row.path.partition("?")[0]).name or "corpo"

        def write(path: Path) -> None:
            path.write_bytes(self.window.engine.body(row.id, side))
            self.window.toast(f"Corpo salvo em {path.name}")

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
            self.window.toast(f"{len(rows)} corpos salvos em {folder.name}")

        self.window.choose_folder(write)

    def save_websocket(self) -> None:
        messages = self.window.detail.websocket.get_buffer().props.text
        if not messages:
            self.window.toast("Esta requisição não tem mensagens WebSocket")
            return

        def write(path: Path) -> None:
            path.write_text(messages)
            self.window.toast(f"Mensagens salvas em {path.name}")

        self.window.choose_file(True, "websocket.txt", write)

    def open_repeat(self) -> None:
        row = self._row()
        if not row:
            return
        text = self.window.detail.request.text()
        times = Gtk.SpinButton.new_with_range(1, 1000, 1)
        times.set_value(10)
        concurrent = Gtk.CheckButton(label="Em paralelo")
        new_session = Gtk.CheckButton(label="Resultados em nova sessão")
        delay = Gtk.SpinButton.new_with_range(0, 60_000, 50)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, halign=Gtk.Align.CENTER)
        for label, spin in (("Vezes", times), ("Intervalo entre envios (ms)", delay)):
            row_box = Gtk.Box(spacing=12)
            row_box.append(Gtk.Label(label=label, xalign=0, hexpand=True))
            row_box.append(spin)
            box.append(row_box)
        for widget in (concurrent, new_session):
            box.append(widget)
        dialog = Adw.AlertDialog(
            heading="Repetir requisição",
            body="Envia a requisição como está no editor.",
            extra_child=box,
        )
        dialog.add_response("cancel", "Cancelar")
        dialog.add_response("send", "Enviar")
        dialog.set_response_appearance("send", Adw.ResponseAppearance.SUGGESTED)

        def on_response(_dialog: Adw.AlertDialog, response: str) -> None:
            if response != "send":
                return
            count = times.get_value_as_int()
            session = self.window.new_session("Repetição") if new_session.get_active() else None
            if self.window.run(
                lambda: self.window.engine.replay(
                    row.id, text, count, concurrent.get_active(), session, delay.get_value_as_int()
                )
            ):
                self.window.toast(f"{count} requisições enviadas")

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
                lambda: self._show_text("Comparação", engine.diff(rows[0].id, rows[1].id))
            )

    def copy_flows(self) -> None:
        self.copied_flows = self._selected_ids()
        self.window.toast(f"{len(self.copied_flows)} requisições copiadas")
        self.window.refresh_detail(keep_edits=True)

    def paste_flows(self) -> None:
        window = self.window
        session = window.current_session()
        window.run(
            lambda: window.toast(
                f"{window.engine.copy_to_session(self.copied_flows, session)} requisições coladas"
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

    def break_here(self) -> None:
        if location := self._location(host_only=False):
            added = Breakpoint(location, request=True, response=True)
            self._change(
                lambda s: replace(
                    s,
                    breakpoints=replace(
                        s.breakpoints, enabled=True, items=(*s.breakpoints.items, added)
                    ),
                ),
                f"Breakpoint em {location}",
            )

    def focus_host(self) -> None:
        if location := self._location(host_only=True):
            self._change(
                lambda s: replace(s, view=replace(s.view, focused=(*s.view.focused, location))),
                f"{location.host} em foco",
            )

    def ignore_host(self) -> None:
        if location := self._location(host_only=True):
            self._change(
                lambda s: replace(
                    s, recording=replace(s.recording, ignore=(*s.recording.ignore, location))
                ),
                f"{location.host} não será mais gravado",
            )

    def exclude_host_from_ssl(self) -> None:
        if location := self._location(host_only=True):
            self._change(
                lambda s: replace(s, ssl=replace(s.ssl, exclude=(*s.ssl.exclude, location))),
                f"SSL de {location.host} não será interceptado nas próximas conexões",
            )

    def block_host(self) -> None:
        if location := self._location(host_only=True):
            self._change(
                lambda s: replace(
                    s,
                    block_list=replace(
                        s.block_list, enabled=True, locations=(*s.block_list.locations, location)
                    ),
                ),
                f"{location.host} bloqueado",
            )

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
            self.window.toast("Selecione o trecho em Base64 no editor")
            return
        selected = editor.buffer.get_text(bounds[0], bounds[1], False)
        try:
            padded = selected.strip() + "=" * (-len(selected.strip()) % 4)
            decoded = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
        except (binascii.Error, ValueError):
            self.window.toast("O trecho selecionado não é Base64 válido")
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
                    "Validação W3C",
                    "\n\n".join(
                        f"{m.severity} (linha {m.line or '?'}): {m.message}\n{m.extract}".strip()
                        for m in messages
                    )
                    or "Nenhum problema encontrado.",
                ),
            )

        self._confirm(
            "Validar resposta",
            f"O corpo desta resposta será enviado para {validate.W3C_VALIDATOR}.",
            "Enviar e validar",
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
            window.copy(url, f"Gist publicado; endereço copiado: {url}")

        self._confirm(
            "Publicar como Gist",
            "A requisição e a resposta, como estão nos editores, serão publicadas num Gist "
            "secreto da sua conta do GitHub (pelo comando gh). Confira se não há segredos nelas.",
            "Publicar",
            lambda: window.in_background(
                lambda: gist.publish(files, f"{row.method} {row.host}{row.path}"), published
            ),
        )


def enable_actions(actions: list[Gio.SimpleAction], enabled: bool) -> None:
    for action in actions:
        action.set_enabled(enabled)
