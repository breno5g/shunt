"""Janela principal: sessões em abas, painel de detalhes e a ligação com o motor.

Toda a lógica de proxy fica em proxy/engine.py; aqui só há interface.
"""

from __future__ import annotations

import logging
import socket
import threading
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk, Pango  # noqa: E402

from .. import system_proxy  # noqa: E402
from ..core import paths  # noqa: E402
from ..core import settings as settings_store  # noqa: E402
from ..core.settings import Settings  # noqa: E402
from ..observability import RecentProblems  # noqa: E402
from ..proxy.certificates import export_root  # noqa: E402
from ..proxy.engine import Engine, FlowRow, Side, view_names  # noqa: E402
from .amf_editor import open_amf_editor  # noqa: E402
from .detail import DetailPanel, MessageEditor  # noqa: E402
from .flow_actions import Action, FlowActions, enable_actions  # noqa: E402
from .flows import FlowBrowser, summary_of  # noqa: E402
from .forms import form_dialog, scrolled, text_view  # noqa: E402
from .profiles_dialog import open_profiles  # noqa: E402
from .settings_dialog import open_settings  # noqa: E402

log = logging.getLogger(__name__)

CONFIG_PATH = paths.config_file()
PROFILES_DIRECTORY = paths.profiles_directory()
CA_DIRECTORY = Path.home() / ".mitmproxy"
CA_CERTIFICATE = CA_DIRECTORY / "mitmproxy-ca-cert.pem"
CA_HINT = f"CA: {CA_CERTIFICATE} (ou abra http://mitm.it pelo proxy)"
# shortcut: comando do p11-kit (Arch/Manjaro/Fedora); em Debian/Ubuntu é
# update-ca-certificates. Detectar a distro quando alguém usar fora daqui.
CA_INSTALL_COMMAND = f"sudo trust anchor --store {CA_CERTIFICATE}"
BREAKPOINT_HINT = (
    "Breakpoint por filtro — ex.: ~d api.exemplo.com & ~q   "
    "(~q só requisição, ~s só resposta; Enter aplica, vazio desliga)"
)
COMPOSE_TEMPLATE = "GET https://exemplo.com/ HTTP/1.1\nUser-Agent: Alfandega\nAccept: */*\n\n"


class Window(Adw.ApplicationWindow):
    def __init__(
        self,
        app: Adw.Application,
        host: str,
        port: int,
        recent_problems: RecentProblems,
        log_file: Path,
        session_file: Path | None = None,
        start_throttling: bool = False,
    ) -> None:
        """`session_file` é aberto ao iniciar; `start_throttling` liga o Throttle só nesta vez."""
        super().__init__(application=app, default_width=1500, default_height=850)
        self.settings = settings_store.load(CONFIG_PATH)
        if start_throttling:
            throttle = replace(self.settings.throttle, enabled=True)
            self.settings = replace(self.settings, throttle=throttle)
        self.host, self.port = host, port
        self.recent_problems, self.log_file = recent_problems, log_file
        self.ca_banner_dismissed = False
        self.auto_save_timer = 0
        self.sessions: dict[int, FlowBrowser] = {}
        self.next_session = 1
        self.actions = FlowActions(self)
        self.single_flow_actions: list[Gio.SimpleAction] = []
        self.toggles: list[tuple[Gtk.ToggleButton, Callable[[Settings], bool]]] = []
        self.system_proxy = system_proxy.SystemProxy() if system_proxy.is_available() else None
        self._build()

        self._show_problem = lambda message: GLib.idle_add(self._show_status, message)
        recent_problems.listeners.append(self._show_problem)
        self.engine = Engine(
            lambda row: GLib.idle_add(self._on_row, row),
            host,
            port,
            on_tls_failed=lambda failed_host: GLib.idle_add(self._on_tls_failed, failed_host),
            on_removed=lambda flow_ids: GLib.idle_add(self._on_removed, flow_ids),
            on_settings_changed=lambda new: GLib.idle_add(self._adopt_settings, new),
            on_recording_changed=lambda on: GLib.idle_add(self.record_button.set_active, on),
            on_quit=lambda: GLib.idle_add(self.close),
            on_client_refused=lambda address: GLib.idle_add(self._on_client_refused, address),
        )
        self.engine.start()
        self.port = self.engine.listen_port() or port  # com --port 0 o sistema escolhe a porta
        self.title_widget.set_subtitle(f"proxy em {self.host}:{self.port}")
        self.new_session()
        error = self.apply_settings(self.settings, save=False)
        if error:
            log.error("Configuração salva não foi aplicada: %s", error)
        if session_file:
            self._load_session_file(session_file)
        self.connect("close-request", self._on_close)

    # --- montagem -----------------------------------------------------------

    def _build(self) -> None:
        self.tabs = Adw.TabView()
        self.tabs.connect("notify::selected-page", lambda *_: self._on_session_selected())
        self.tabs.connect("close-page", self._on_close_session)
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        left.append(Adw.TabBar(view=self.tabs, autohide=False))
        left.append(self.tabs)

        self.detail = DetailPanel(
            view_names(),
            on_view_changed=lambda: self.refresh_detail(keep_edits=True),
            on_save_notes=self._save_notes,
            toast=self.toast,
            on_edit_body=self._edit_body,
        )
        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        right.append(self._build_flow_bar())
        right.append(self.detail)
        paned = Gtk.Paned(start_child=left, end_child=right, position=720, vexpand=True)
        layout = Adw.ToolbarView(content=paned)
        layout.add_top_bar(self._build_header())
        self.ca_banner = Adw.Banner(button_label="Copiar comando de instalação")
        self.ca_banner.connect("button-clicked", lambda _banner: self._copy_ca_command())
        layout.add_top_bar(self.ca_banner)
        self.access_banner = Adw.Banner(button_label="Liberar este endereço")
        self.access_banner.connect("button-clicked", lambda _banner: self._allow_refused_client())
        self.refused_client = ""
        layout.add_top_bar(self.access_banner)
        layout.add_bottom_bar(self._build_bottom())
        self.toasts = Adw.ToastOverlay(child=layout)
        self.set_content(self.toasts)

    def _action(self, name: str, handler: Callable[[], None]) -> Gio.SimpleAction:
        action = Gio.SimpleAction.new(name, None)
        action.connect("activate", lambda *_: handler())
        self.add_action(action)
        return action

    def _menu(
        self, sections: tuple[tuple[Action, ...], ...]
    ) -> tuple[Gio.Menu, list[Gio.SimpleAction]]:
        menu, actions = Gio.Menu(), []
        for entries in sections:
            section = Gio.Menu()
            for label, name, handler in entries:
                actions.append(self._action(name, handler))
                section.append(label, f"win.{name}")
            menu.append_section(None, section)
        return menu, actions

    def _setting_toggle(
        self,
        label: str,
        tooltip: str,
        read: Callable[[Settings], bool],
        write: Callable[[Settings, bool], Settings],
    ) -> Gtk.ToggleButton:
        """Botão que liga/desliga uma ferramenta e acompanha as configurações."""
        button = Gtk.ToggleButton(label=label, tooltip_text=tooltip, active=read(self.settings))

        def on_toggled(button: Gtk.ToggleButton) -> None:
            if button.get_active() == read(self.settings):
                return  # só espelhando uma mudança vinda das configurações
            error = self.apply_settings(write(self.settings, button.get_active()))
            if error:
                self.toast(error)

        button.connect("toggled", on_toggled)
        self.toggles.append((button, read))
        return button

    def _build_header(self) -> Adw.HeaderBar:
        self.title_widget = Adw.WindowTitle(title="Alfândega", subtitle="proxy iniciando…")
        header = Adw.HeaderBar(title_widget=self.title_widget)
        self.record_button = Gtk.ToggleButton(
            icon_name="media-record-symbolic",
            active=True,
            tooltip_text="Gravando — clique para pausar",
        )
        self.record_button.connect("toggled", self._on_record_toggled)
        clear = Gtk.Button(icon_name="edit-clear-all-symbolic", tooltip_text="Limpar a sessão")
        clear.connect("clicked", lambda _b: self.clear())
        for widget in (
            self.record_button,
            clear,
            self._setting_toggle(
                "Throttle",
                "Simular rede lenta",
                lambda s: s.throttle.enabled,
                lambda s, on: replace(s, throttle=replace(s.throttle, enabled=on)),
            ),
            self._setting_toggle(
                "Breakpoints",
                "Pausar nas localizações configuradas",
                lambda s: s.breakpoints.enabled,
                lambda s, on: replace(s, breakpoints=replace(s.breakpoints, enabled=on)),
            ),
            self._setting_toggle(
                "SSL",
                "Interceptar HTTPS (SSL Proxying)",
                lambda s: s.ssl.enabled,
                lambda s, on: replace(s, ssl=replace(s.ssl, enabled=on)),
            ),
        ):
            header.pack_start(widget)

        self._action("find", self._focus_search)
        menu, _ = self._menu(
            (
                (
                    ("Nova sessão", "new-session", lambda: self._show_session(self.new_session())),
                    ("Nova requisição…", "compose", self._open_compose),
                    ("Abrir sessão…", "open", self._open_session),
                    ("Salvar sessão…", "save", lambda: self._save_session(only_selected=False)),
                    (
                        "Exportar selecionadas…",
                        "export-selected",
                        lambda: self._save_session(only_selected=True),
                    ),
                ),
                (
                    ("Configurações…", "settings", self._open_settings),
                    ("Perfis…", "profiles", self._open_profiles),
                    ("Importar configurações…", "import-settings", self._import_settings),
                    ("Exportar configurações…", "export-settings", self._export_settings),
                ),
                (
                    ("Conexões ativas…", "connections", self._open_connections),
                    ("Exportar gráfico…", "export-chart", self._export_chart),
                    ("Log de erros…", "error-log", self._open_error_log),
                    ("Endereços desta máquina…", "addresses", self._open_addresses),
                ),
                (
                    ("Salvar certificado raiz…", "save-ca", self._save_ca),
                    ("Importar certificado raiz…", "import-ca", self._import_ca),
                    ("Copiar comando de instalação da CA", "ca", self._copy_ca_command),
                    ("Gerar novo certificado raiz…", "reset-ca", self._reset_ca),
                ),
            )
        )
        if self.system_proxy:
            toggle = Gio.SimpleAction.new_stateful(
                "system-proxy", None, GLib.Variant.new_boolean(False)
            )
            toggle.connect("activate", self._on_system_proxy)
            self.add_action(toggle)
            menu.append("Usar como proxy do sistema (GNOME)", "win.system-proxy")
        header.pack_end(
            Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu, tooltip_text="Menu")
        )
        return header

    def _build_flow_bar(self) -> Gtk.Widget:
        self.resume_button = Gtk.Button(
            label="Continuar",
            css_classes=["suggested-action"],
            tooltip_text="Aplica a edição e libera o flow pausado",
        )
        self.resume_button.connect("clicked", lambda _b: self._resume())
        self.kill_button = Gtk.Button(label="Descartar", css_classes=["destructive-action"])
        self.kill_button.connect("clicked", lambda _b: self._kill())
        self.release_button = Gtk.Button(
            label="Sem editar", tooltip_text="Libera o flow pausado ignorando as edições"
        )
        self.release_button.connect("clicked", lambda _b: self._release_unchanged())
        self.replay_button = Gtk.Button(
            label="Reenviar", tooltip_text="Envia a requisição como está no editor"
        )
        self.replay_button.connect("clicked", lambda _b: self._replay())

        menu, self.single_flow_actions = self._menu(self.actions.sections())
        selection_menu, _ = self._menu((self.actions.selection_section(),))
        menu.append_section(None, selection_menu)
        bar = Gtk.Box(spacing=6, margin_top=6, margin_bottom=6, margin_start=6, margin_end=6)
        self.detail.switcher.set_hexpand(True)
        self.detail.switcher.set_halign(Gtk.Align.START)
        for widget in (
            self.detail.switcher,
            Gtk.MenuButton(
                icon_name="view-more-symbolic", menu_model=menu, tooltip_text="Mais ações"
            ),
            self.replay_button,
            self.kill_button,
            self.release_button,
            self.resume_button,
        ):
            bar.append(widget)
        return bar

    def _build_bottom(self) -> Gtk.Widget:
        self.breakpoint_entry = Gtk.Entry(placeholder_text=BREAKPOINT_HINT, hexpand=True)
        self.breakpoint_entry.connect("activate", self._on_breakpoint)
        self.status = Gtk.Label(
            label=CA_HINT, xalign=1, ellipsize=Pango.EllipsizeMode.END, hexpand=True
        )
        bottom = Gtk.Box(spacing=12, margin_top=6, margin_bottom=6, margin_start=6, margin_end=6)
        bottom.append(self.breakpoint_entry)
        bottom.append(self.status)
        return bottom

    # --- sessões --------------------------------------------------------------

    @property
    def browser(self) -> FlowBrowser:
        """O navegador da sessão que está na aba aberta."""
        return self.sessions[self.current_session()]

    def current_session(self) -> int:
        page = self.tabs.get_selected_page()
        child = page.get_child() if page else None
        return next(number for number, browser in self.sessions.items() if browser is child)

    def new_session(self, title: str = "") -> int:
        """Cria uma sessão em outra aba (sem mudar para ela) e devolve o número dela."""
        number = self.next_session
        self.next_session += 1
        browser = FlowBrowser(self.refresh_detail, self._set_engine_filter)
        browser.has_focus_rules = bool(self.settings.view.focused)
        self._configure_columns(browser)
        self.sessions[number] = browser
        self.tabs.append(browser).set_title(title or f"Sessão {number}")
        return number

    def _show_session(self, number: int) -> None:
        self.tabs.set_selected_page(self.tabs.get_page(self.sessions[number]))

    def _on_session_selected(self) -> None:
        if not self.sessions or not self.tabs.get_selected_page():
            return
        self.engine.active_session = self.current_session()
        # O motor guarda um filtro só: vale o da sessão que está aberta.
        self.run(lambda: self.engine.set_view_filter(self.browser.engine_expression()))
        self.refresh_detail()

    def _on_close_session(self, tabs: Adw.TabView, page: Adw.TabPage) -> bool:
        number = next(n for n, browser in self.sessions.items() if browser is page.get_child())
        if len(self.sessions) == 1:
            self.new_session()  # sempre existe uma sessão para receber o tráfego
        self.run(lambda: self.engine.remove(set(self.sessions[number].items)))
        del self.sessions[number]
        tabs.close_page_finish(page, True)
        return True

    def _set_engine_filter(self, expression: str) -> None:
        self.engine.set_view_filter(expression)

    def _configure_columns(self, browser: FlowBrowser) -> None:
        view = self.settings.view
        browser.set_columns(view.hidden_columns, view.header_columns, self._on_columns_hidden)

    def _on_columns_hidden(self, hidden: tuple[str, ...]) -> None:
        if hidden != self.settings.view.hidden_columns:
            view = replace(self.settings.view, hidden_columns=hidden)
            error = self.apply_settings(replace(self.settings, view=view))
            if error:
                self.toast(error)

    def _on_row(self, row: FlowRow) -> None:
        browser = self.sessions.get(row.session)
        if browser is None:
            return  # a sessão foi fechada enquanto a linha estava a caminho
        current = self.browser.current()
        browser.upsert(row)
        if current and current.id == row.id:
            self.refresh_detail(keep_edits=True)
        elif row.intercepted and not (current and current.intercepted):
            self._show_session(row.session)
            browser.select(row.id)
            self.present()

    def _on_removed(self, flow_ids: set[str]) -> None:
        for browser in self.sessions.values():
            browser.remove_flows(flow_ids)

    def _on_record_toggled(self, button: Gtk.ToggleButton) -> None:
        self.engine.recording = button.get_active()
        button.set_tooltip_text(
            "Gravando — clique para pausar"
            if button.get_active()
            else "Pausado — clique para gravar"
        )

    def clear(self) -> None:
        # As remoções voltam por on_removed, na ordem certa em relação às linhas.
        self.run(lambda: self.engine.clear(self.current_session()))

    def choose_file(self, save: bool, name: str, then: Callable[[Path], object]) -> None:
        dialog = Gtk.FileDialog(initial_name=name) if save else Gtk.FileDialog()

        def done(dialog: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
            try:
                file = dialog.save_finish(result) if save else dialog.open_finish(result)
            except GLib.Error:
                return  # cancelado
            path = file.get_path() if file else None
            if path:
                self.run(lambda: then(Path(path)))

        (dialog.save if save else dialog.open)(self, None, done)

    def choose_folder(self, then: Callable[[Path], object]) -> None:
        def done(dialog: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
            try:
                folder = dialog.select_folder_finish(result)
            except GLib.Error:
                return  # cancelado
            path = folder.get_path() if folder else None
            if path:
                self.run(lambda: then(Path(path)))

        Gtk.FileDialog().select_folder(self, None, done)

    def _load_session_file(self, path: Path) -> None:
        """Abre o arquivo numa sessão nova, lendo-o fora da interface (pode ser grande)."""
        session = self.new_session(path.name)

        def loaded(count: int) -> None:
            self._show_session(session)
            self.toast(f"{count} requisições carregadas de {path.name}")

        def failed() -> None:
            self.tabs.close_page(self.tabs.get_page(self.sessions[session]))

        self.in_background(lambda: self.engine.load_session(path, session), loaded, failed)

    def _open_session(self) -> None:
        self.choose_file(False, "", self._load_session_file)

    def _save_session(self, only_selected: bool) -> None:
        only = {row.id for row in self.browser.selected_rows()} if only_selected else None
        if only_selected and not only:
            self.toast("Nenhuma requisição selecionada")
            return
        session = self.current_session()
        # .har abre em qualquer ferramenta; .csv é um resumo; o resto é o formato do mitmproxy.
        self.choose_file(
            True,
            "sessao.har",
            lambda path: self.toast(
                f"{self.engine.save_session(path, only, session)} requisições salvas em {path.name}"
            ),
        )

    def _restart_auto_save(self) -> None:
        if self.auto_save_timer:
            GLib.source_remove(self.auto_save_timer)
            self.auto_save_timer = 0
        config = self.settings.auto_save
        if config.enabled and config.directory and config.interval_minutes > 0:
            self.auto_save_timer = GLib.timeout_add_seconds(
                config.interval_minutes * 60, self._auto_save
            )

    def _auto_save(self) -> bool:
        config = self.settings.auto_save
        directory = Path(config.directory).expanduser()
        name = f"alfandega-{datetime.now():%Y%m%d%H%M}.{config.file_format}"
        session = self.current_session()

        def save() -> None:
            directory.mkdir(parents=True, exist_ok=True)
            count = self.engine.save_session(directory / name, session=session)
            log.info("Auto Save gravou %s requisições em %s", count, directory / name)

        if self.browser.items and self.run(save) and config.clear_after_saving:
            self.clear()
        return True  # continua repetindo

    # --- detalhe ------------------------------------------------------------

    def refresh_detail(self, keep_edits: bool = False) -> None:
        if not self.sessions or not self.tabs.get_selected_page():
            return
        browser = self.browser
        row = browser.current()
        selected = browser.selected_rows()
        node = browser.selected_node()
        paused = bool(row and row.intercepted)
        self.resume_button.set_sensitive(paused)
        self.kill_button.set_sensitive(paused)
        self.release_button.set_sensitive(paused)
        self.replay_button.set_sensitive(bool(row))
        enable_actions(self.single_flow_actions, bool(row))
        for name, enabled in (
            ("compare", len(selected) == 2),
            ("save-all-bodies", bool(selected)),
            ("copy-flows", bool(selected)),
            ("paste-flows", bool(self.actions.copied_flows)),
            ("remove-selected", bool(selected)),
            ("clear-others", bool(selected)),
            ("export-selected", bool(selected)),
        ):
            action = self.lookup_action(name)
            if isinstance(action, Gio.SimpleAction):
                action.set_enabled(enabled)
        detail = None
        if row:
            try:
                detail = self.engine.detail(row.id, self.detail.view(), self.detail.side())
            except KeyError:
                detail = None  # descartado pelo limite de gravação neste instante
        summary = ""
        if detail is None and node is not None:
            summary = summary_of(node)
        elif detail is None and len(selected) > 1:
            summary = f"{len(selected)} requisições selecionadas"
        self.detail.display(detail, keep_edits, summary)
        # Uma requisição sozinha é mostrada no contexto das que estão visíveis.
        charted = selected if len(selected) > 1 else browser.visible_rows()
        self.detail.chart.set_rows(charted, row.id if row else "")
        if paused and detail:
            self.detail.stack.set_visible_child_name("response" if detail.response else "request")

    def run(self, action: Callable[[], object]) -> bool:
        """Roda uma ação; erro vira aviso na tela em vez de sumir no terminal."""
        try:
            action()
            return True
        except (ValueError, OSError) as error:
            self.toast(str(error))
        except Exception as error:
            log.exception("Falha inesperada")
            self.toast(f"Falha inesperada: {error}")
        return False

    def in_background[T](
        self,
        work: Callable[[], T],
        done: Callable[[T], object],
        failed: Callable[[], object] = lambda: None,
    ) -> None:
        """Roda `work` fora da interface (rede, comandos, arquivos grandes).

        O resultado vai para `done`; se `work` falhar, `failed` roda e o erro aparece na tela.
        """

        def report(failure: Exception) -> bool:
            failed()
            self.run(lambda: _raise(failure))
            return False

        def worker() -> None:
            try:
                result = work()
            except Exception as error:
                GLib.idle_add(report, error)
            else:
                GLib.idle_add(lambda: self.run(lambda: done(result)) and False)

        threading.Thread(target=worker, name="alfandega-tarefa", daemon=True).start()

    def copy(self, text: str, message: str) -> None:
        self.get_clipboard().set(text)
        self.toast(message)

    def _resume(self) -> None:
        row = self.browser.current()
        detail = self.detail
        request, response = detail.request.text(), detail.response.text()
        # A fase pausada é a resposta quando ela já existe; o corpo editado é o daquela fase.
        body = (detail.response if response else detail.request).body_override
        if row and self.run(lambda: self.engine.resume(row.id, request, response, body)):
            detail.mark_sent()

    def _release_unchanged(self) -> None:
        if (row := self.browser.current()) and self.run(
            lambda: self.engine.resume_unchanged(row.id)
        ):
            self.detail.mark_sent()

    def _edit_body(self, editor: MessageEditor) -> None:
        """Editor estruturado do corpo binário: AMF por campo, Protobuf como texto."""
        row = self.browser.current()
        if row is None:
            return
        side: Side = "response" if editor is self.detail.response else "request"
        content_type = editor.content_type().lower()
        if "amf" in content_type:
            self._edit_amf(editor, row.id, side)
        else:
            self._edit_protobuf(editor, row.id, side)

    def _edit_protobuf(self, editor: MessageEditor, flow_id: str, side: Side) -> None:
        try:
            text = self.engine.protobuf_text(flow_id, side, editor.body_override)
        except ValueError as error:
            self.toast(f"Só corpos AMF ou Protobuf com descritor são editáveis aqui: {error}")
            return
        view = text_view()
        view.get_buffer().set_text(text)

        def apply() -> str | None:
            try:
                body = self.engine.protobuf_encode(flow_id, side, view.get_buffer().props.text)
            except ValueError as error:
                return str(error)
            editor.set_body_override(body)
            return None

        form_dialog(self, "Editar Protobuf", scrolled(view), "Aplicar", apply)

    def _edit_amf(self, editor: MessageEditor, flow_id: str, side: Side) -> None:
        body = editor.body_override
        self.run(
            lambda: open_amf_editor(
                self,
                self.engine.body(flow_id, side) if body is None else body,
                editor.set_body_override,
            )
        )

    def _kill(self) -> None:
        if row := self.browser.current():
            self.run(lambda: self.engine.kill(row.id))

    def _replay(self) -> None:
        row = self.browser.current()
        request = self.detail.request
        if row and self.run(
            lambda: self.engine.replay(row.id, request.text(), body=request.body_override)
        ):
            self.toast("Requisição reenviada")

    def _save_notes(self, notes: str) -> None:
        row = self.browser.current()
        if row and self.run(lambda: self.engine.set_notes(row.id, notes)):
            self.detail.notes.get_buffer().set_modified(False)
            self.toast("Nota salva")

    # --- composição e configurações -------------------------------------------

    def _open_compose(self) -> None:
        view = text_view()
        view.get_buffer().set_text(COMPOSE_TEMPLATE)

        def send() -> str | None:
            try:
                self.engine.compose(view.get_buffer().props.text)
            except ValueError as error:
                return str(error)
            return None

        form_dialog(self, "Nova requisição", scrolled(view), "Enviar", send)

    def _open_settings(self) -> None:
        open_settings(self, self.settings, self.apply_settings)

    def _open_profiles(self) -> None:
        open_profiles(self, PROFILES_DIRECTORY, lambda: self.settings, self.apply_settings)

    def apply_settings(self, new: Settings, save: bool = True) -> str | None:
        """Aplica e salva. Devolve a mensagem de erro, ou None se deu certo."""
        try:
            self.engine.apply_settings(new)
        except ValueError as error:
            return str(error)
        self._adopt_settings(new)
        if not save:
            return None
        try:
            settings_store.save(CONFIG_PATH, new)
        except OSError as error:
            log.exception("Não consegui salvar %s", CONFIG_PATH)
            return f"Aplicado, mas não foi salvo: {error}"
        return None

    def _adopt_settings(self, new: Settings) -> None:
        """Reflete na interface configurações que o motor já está usando."""
        previous, self.settings = self.settings, new
        for button, read in self.toggles:
            button.set_active(read(new))
        has_focus_rules = bool(new.view.focused)
        for browser in self.sessions.values():
            if new.view != previous.view:
                self._configure_columns(browser)
            if new.view.focused != previous.view.focused:
                browser.has_focus_rules = has_focus_rules
                # As linhas chegam reemitidas pelo motor; a árvore é remontada depois delas.
                GLib.idle_add(browser.rebuild_tree)
        self._restart_auto_save()

    def _import_settings(self) -> None:
        def load(path: Path) -> None:
            error = self.apply_settings(settings_store.load(path))
            self.toast(error or f"Configurações importadas de {path.name}")

        self.choose_file(False, "", load)

    def _export_settings(self) -> None:
        def write(path: Path) -> None:
            settings_store.save(path, self.settings)
            self.toast(f"Configurações exportadas para {path.name}")

        self.choose_file(True, "alfandega-config.json", write)

    # --- breakpoint, certificado, proxy do sistema, status ----------------------

    def _on_breakpoint(self, entry: Gtk.Entry) -> None:
        expression = entry.get_text()
        if self.run(lambda: self.engine.set_breakpoint(expression)):
            entry.remove_css_class("error")
            self.toast("Breakpoint ativo" if expression.strip() else "Breakpoint desligado")
        else:
            entry.add_css_class("error")

    def _on_client_refused(self, address: str) -> None:
        """Outra máquina tentou usar o proxy: pergunta, como o Charles, se pode liberar."""
        self.refused_client = address
        self.access_banner.set_title(
            f"{address} tentou usar o proxy e foi recusado pelo controle de acesso."
        )
        self.access_banner.set_revealed(True)

    def _allow_refused_client(self) -> None:
        self.access_banner.set_revealed(False)
        proxy = self.settings.proxy
        allowed = (*proxy.allowed_clients, self.refused_client)
        error = self.apply_settings(
            replace(self.settings, proxy=replace(proxy, allowed_clients=allowed))
        )
        self.toast(error or f"{self.refused_client} liberado")

    def _on_tls_failed(self, host: str) -> None:
        # Só até o usuário dispensar: app com certificate pinning falharia para sempre.
        if not self.ca_banner_dismissed:
            self.ca_banner.set_title(
                f"{host} recusou o certificado do proxy, então nada dele aparece na lista. "
                "Instale a CA do Alfândega no sistema (uma vez) e reinicie o navegador."
            )
            self.ca_banner.set_revealed(True)

    def _copy_ca_command(self) -> None:
        self.ca_banner_dismissed = True
        self.ca_banner.set_revealed(False)
        self.copy(CA_INSTALL_COMMAND, "Comando copiado: cole num terminal e reinicie o navegador")

    def _save_ca(self) -> None:
        """PEM (.pem/.crt), DER (.cer/.der) ou PKCS#12 com a chave (.p12/.pfx, pede senha)."""

        def export(path: Path, password: str = "") -> None:
            export_root(CA_DIRECTORY, path, password)
            self.toast(f"Certificado salvo em {path.name}")

        def write(path: Path) -> None:
            if path.suffix.lower() not in (".p12", ".pfx"):
                export(path)
                return
            entry = Gtk.PasswordEntry(show_peek_icon=True)
            dialog = Adw.AlertDialog(
                heading="Senha do arquivo PKCS#12",
                body="O arquivo leva a chave privada do certificado raiz: proteja-o com uma senha.",
                extra_child=entry,
            )
            dialog.add_response("cancel", "Cancelar")
            dialog.add_response("save", "Salvar")
            dialog.set_response_appearance("save", Adw.ResponseAppearance.SUGGESTED)
            dialog.connect(
                "response",
                lambda _d, response: (
                    response == "save" and self.run(lambda: export(path, entry.get_text()))
                ),
            )
            dialog.present(self)

        self.choose_file(True, "alfandega-ca.pem", write)

    def _import_ca(self) -> None:
        """Troca a CA por uma de fora (chave + certificado em PEM), para compartilhar no time."""

        def install(path: Path) -> None:
            install_root_certificate(path, CA_DIRECTORY)
            self.toast("Certificado raiz importado; feche e abra o Alfândega para usá-lo")

        self.choose_file(False, "", install)

    def _reset_ca(self) -> None:
        dialog = Adw.AlertDialog(
            heading="Gerar novo certificado raiz?",
            body="O certificado atual é apagado e outro é criado na próxima vez que o "
            "Alfândega abrir. Você terá de instalar o novo no sistema e nos aparelhos.",
        )
        dialog.add_response("cancel", "Cancelar")
        dialog.add_response("reset", "Apagar o atual")
        dialog.set_response_appearance("reset", Adw.ResponseAppearance.DESTRUCTIVE)

        def on_response(_dialog: Adw.AlertDialog, response: str) -> None:
            if response == "reset" and self.run(
                lambda: [file.unlink() for file in CA_DIRECTORY.glob("mitmproxy-ca*")]
            ):
                self.toast("Certificado apagado; feche e abra o Alfândega para gerar o novo")

        dialog.connect("response", on_response)
        dialog.present(self)

    def _on_system_proxy(self, action: Gio.SimpleAction, _parameter: object) -> None:
        if not self.system_proxy:
            return
        if self.system_proxy.enabled:
            self.system_proxy.disable()
        else:
            self.system_proxy.enable("127.0.0.1", self.port)
        action.set_state(GLib.Variant.new_boolean(self.system_proxy.enabled))
        self.toast(
            "O sistema agora usa o Alfândega como proxy"
            if self.system_proxy.enabled
            else "Proxy do sistema restaurado"
        )

    def _show_text(self, title: str, text: str) -> None:
        view = text_view(editable=False)
        view.get_buffer().set_text(text)
        form_dialog(self, title, scrolled(view), "Fechar", lambda: None)

    def _focus_search(self) -> None:
        self.browser.search.grab_focus()

    def _open_addresses(self) -> None:
        """Os IPs para configurar outro aparelho (o "Local IP Address" do Charles)."""
        addresses = "\n".join(f"{address}:{self.port}" for address in local_addresses())
        only_local = self.host in ("127.0.0.1", "localhost", "::1")
        hint = (
            "\n\nO proxy está aceitando só esta máquina. Para outros aparelhos, abra com "
            "--listen-host 0.0.0.0 e libere o IP deles no Controle de acesso."
            if only_local
            else "\n\nNo aparelho, use um destes como proxy HTTP e abra http://mitm.it para "
            "instalar o certificado."
        )
        self._show_text("Endereços desta máquina", (addresses or "Nenhum endereço de rede.") + hint)

    def _export_chart(self) -> None:
        def write(path: Path) -> None:
            self.detail.chart.export_png(path)
            self.toast(f"Gráfico salvo em {path.name}")

        self.choose_file(True, "grafico.png", write)

    def _open_connections(self) -> None:
        self.run(
            lambda: self._show_text(
                "Conexões ativas",
                "\n".join(self.engine.active_connections()) or "Nenhuma conexão aberta agora.",
            )
        )

    def _open_error_log(self) -> None:
        entries = "\n".join(self.recent_problems.entries) or "Nenhum aviso ou erro até agora."
        self._show_text("Log de erros", f"{entries}\n\nLog completo: {self.log_file}")

    def toast(self, message: str) -> None:
        self.toasts.add_toast(Adw.Toast(title=message))

    def _show_status(self, message: str) -> None:
        self.status.set_label(message)
        self.status.set_tooltip_text(message)

    def _on_close(self, _window: Window) -> bool:
        self.recent_problems.listeners.remove(self._show_problem)
        if self.auto_save_timer:
            GLib.source_remove(self.auto_save_timer)
        if self.system_proxy:
            self.system_proxy.disable()  # não deixar o sistema apontando para um proxy morto
        self.engine.stop()
        return False


def local_addresses() -> list[str]:
    """Endereços IPv4 desta máquina na rede, o principal primeiro (sem os de loopback)."""
    found: list[str] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))  # nada é enviado: só escolhe a interface de saída
            found.append(probe.getsockname()[0])
        except OSError:
            pass  # sem rota: fica só o que o nome da máquina resolver
    try:
        resolved = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
    except OSError:
        resolved = []
    found += [str(info[4][0]) for info in resolved]
    return list(dict.fromkeys(address for address in found if not address.startswith("127.")))


def install_root_certificate(source: Path, ca_directory: Path) -> None:
    """Põe `source` (PEM com a chave privada e o certificado) como CA do proxy.

    Os arquivos derivados da CA antiga são apagados para o mitmproxy recriá-los.
    Levanta ValueError, sem mexer em nada, se o arquivo não tiver as duas partes.
    """
    content = source.read_text(errors="replace")
    if "PRIVATE KEY-----" not in content or "-----BEGIN CERTIFICATE-----" not in content:
        raise ValueError("O arquivo precisa ter a chave privada e o certificado em PEM, juntos.")
    ca_directory.mkdir(parents=True, exist_ok=True)
    for derived in ca_directory.glob("mitmproxy-ca*"):
        derived.unlink()
    target = ca_directory / "mitmproxy-ca.pem"
    target.write_text(content)
    target.chmod(0o600)


def _raise(error: BaseException) -> None:
    raise error
