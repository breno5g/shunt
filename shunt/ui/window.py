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
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

from .. import system_proxy  # noqa: E402
from ..core import paths  # noqa: E402
from ..core import settings as settings_store  # noqa: E402
from ..core.headline import headline  # noqa: E402
from ..core.settings import Settings  # noqa: E402
from ..i18n import tr  # noqa: E402
from ..observability import RecentProblems  # noqa: E402
from ..proxy.certificates import export_root  # noqa: E402
from ..proxy.engine import Engine, FlowRow, Side, view_names  # noqa: E402
from .amf_editor import open_amf_editor  # noqa: E402
from .detail import DetailPanel, MessageEditor  # noqa: E402
from .dots import Dots, split_size  # noqa: E402
from .flow_actions import FLOW_MENU, ORIGIN_MENU, RULES, FlowActions, build_menu  # noqa: E402
from .flows import ALL_ORIGINS, EMPTY_TITLE, FlowBrowser, summary_of, tone_of  # noqa: E402
from .forms import form_dialog, scrolled, text_view  # noqa: E402
from .owl import Owl  # noqa: E402
from .profiles_dialog import open_profiles  # noqa: E402
from .settings_dialog import open_settings  # noqa: E402

log = logging.getLogger(__name__)

CONFIG_PATH = paths.config_file()
PROFILES_DIRECTORY = paths.profiles_directory()
CA_DIRECTORY = Path.home() / ".mitmproxy"
CA_CERTIFICATE = CA_DIRECTORY / "mitmproxy-ca-cert.pem"
# shortcut: comando do p11-kit (Arch/Manjaro/Fedora); em Debian/Ubuntu é
# update-ca-certificates. Detectar a distro quando alguém usar fora daqui.
CA_INSTALL_COMMAND = f"sudo trust anchor --store {CA_CERTIFICATE}"
BREAKPOINT_TITLE = tr("Pausar por filtro")
BREAKPOINT_EXAMPLE = "~d api.exemplo.com & ~q"
BREAKPOINT_HINT = tr("~q só a requisição, ~s só a resposta. Enter aplica; vazio desliga.")
COMPOSE_TEMPLATE = "GET https://exemplo.com/ HTTP/1.1\nUser-Agent: Shunt\nAccept: */*\n\n"


# ação → (teclas, o que faz); o app registra as teclas e o diálogo de atalhos as lista
SHORTCUTS = {
    "win.find": ("<Ctrl>f", tr("Filtrar requisições")),
    "win.replay": ("<Ctrl>r", tr("Reenviar a requisição aberta")),
    "win.break-here": ("<Ctrl>b", tr("Breakpoint nesta URL")),
    "win.remove-selected": ("Delete", tr("Remover as selecionadas")),
    "win.clear": ("<Ctrl>k", tr("Limpar a sessão")),
    "win.new-session": ("<Ctrl>t", tr("Nova sessão")),
    "win.open": ("<Ctrl>o", tr("Abrir sessão")),
    "win.save": ("<Ctrl>s", tr("Salvar sessão")),
    "win.compose": ("<Ctrl>n", tr("Nova requisição")),
    "win.settings": ("<Ctrl>comma", tr("Configurações")),
    "win.shortcuts": ("<Ctrl>question", tr("Atalhos de teclado")),
}
APP_ICON = "io.github.shunt"
ICONS_DIRECTORY = Path(__file__).with_name("icons")


def use_app_icons() -> str:
    """Põe os ícones do app no tema e devolve o nome do simbólico.

    Sem instalar nada no sistema: rodando do repositório, o tema de ícones não os acharia.
    """
    display = Gdk.Display.get_default()
    if display is not None:
        theme = Gtk.IconTheme.get_for_display(display)
        if str(ICONS_DIRECTORY) not in (theme.get_search_path() or []):
            theme.add_search_path(str(ICONS_DIRECTORY))
    return f"{APP_ICON}-symbolic"


def _label_icon(page: Adw.StatusPage, label: str) -> None:
    """Names the status page's icon for screen readers (Adw keeps the Gtk.Image to itself)."""
    # shortcut: walks AdwStatusPage's private children to its ".icon" image;
    # recheck when libadwaita changes it.
    child = page.get_first_child()
    stack = [child] if child else []
    while stack:
        widget = stack.pop()
        if isinstance(widget, Gtk.Image) and widget.has_css_class("icon"):
            widget.update_property([Gtk.AccessibleProperty.LABEL], [label])
            return
        sub = widget.get_first_child()
        while sub:
            stack.append(sub)
            sub = sub.get_next_sibling()


class EmptyState(Adw.Bin):
    """Sessão sem requisições: para onde apontar o cliente e o que falta para ver HTTPS."""

    def __init__(
        self,
        address: str,
        on_copy_address: Callable[[], None],
        on_copy_ca_command: Callable[[], None],
        on_resume: Callable[[], None],
        offer_system_proxy: bool,
    ) -> None:
        super().__init__()
        self._address = address
        self.resume = Gtk.Button(label=tr("Retomar a gravação"))
        self.resume.connect("clicked", lambda _b: on_resume())
        self.copy_address = Gtk.Button(label=tr("Copiar endereço do proxy"))
        self.copy_address.connect("clicked", lambda _b: on_copy_address())
        copy_ca = Gtk.Button(label=tr("Copiar comando de instalação do certificado"))
        copy_ca.connect("clicked", lambda _b: on_copy_ca_command())
        buttons = [self.resume, self.copy_address, copy_ca]
        if offer_system_proxy:
            buttons.append(
                Gtk.Button(label=tr("Usar como proxy do sistema"), action_name="win.system-proxy")
            )
        actions = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12, halign=Gtk.Align.CENTER)
        for button in buttons:
            button.add_css_class("pill")
            actions.append(button)
        # The family owl takes the status page's icon place: awake while waiting,
        # asleep while paused.
        self.owl = Owl()
        self.page = Adw.StatusPage(paintable=self.owl, child=actions)
        self.page.add_css_class("owl-page")
        self.page.connect("map", lambda _w: self.owl.play())
        self.page.connect("unmap", lambda _w: self.owl.stop())
        self.set_child(self.page)
        self.set_recording(True)

    def set_recording(self, recording: bool) -> None:
        """Uma ação principal por vez: retomar quando pausado; senão, copiar o endereço."""
        self.resume.set_visible(not recording)
        for button, primary in ((self.resume, not recording), (self.copy_address, recording)):
            (button.add_css_class if primary else button.remove_css_class)("suggested-action")
        self.page.set_title(EMPTY_TITLE if recording else tr("Gravação pausada"))
        self.owl.set_mood("idle" if recording else "nap")
        _label_icon(self.page, tr("Coruja, acordada") if recording else tr("Coruja, cochilando"))
        self.page.set_description(
            tr(
                "Aponte o navegador ou o app para o proxy em {address}.\nPara ver "
                "HTTPS, instale o certificado do Shunt no sistema (uma vez só)."
            ).format(address=self._address)
            if recording
            else tr("Nada é registrado enquanto a gravação está pausada.")
        )


DETAIL_WIDTH = 600  # o detalhe começa com essa largura; quem cresce e encolhe é a lista


def _place_divider(paned: Gtk.Widget, _clock: object) -> bool:
    """Põe a divisória a DETAIL_WIDTH da direita, uma vez, assim que a janela tem largura."""
    width = paned.get_width()
    if width and isinstance(paned, Gtk.Paned):
        paned.set_position(width - DETAIL_WIDTH)
    return GLib.SOURCE_CONTINUE if not width else GLib.SOURCE_REMOVE


def follow_theme(window: Gtk.Window) -> None:
    """Marca a janela com gt-dark ou gt-light, de onde o style.css tira as cores da família."""
    manager = Adw.StyleManager.get_default()

    def sync(*_args: object) -> None:
        dark = manager.get_dark()
        window.add_css_class("gt-dark" if dark else "gt-light")
        window.remove_css_class("gt-light" if dark else "gt-dark")

    manager.connect("notify::dark", sync)
    sync()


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
        follow_theme(self)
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
        self._show_subtitle()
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
        self.left = left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        left.append(Adw.TabBar(view=self.tabs))  # some com uma sessão só: menos moldura
        left.append(self.tabs)

        self.detail = DetailPanel(
            view_names(),
            on_view_changed=lambda: self.refresh_detail(keep_edits=True),
            on_save_notes=self._save_notes,
            toast=self.toast,
            on_edit_body=self._edit_body,
        )
        self.right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.right.append(self._build_flow_bar())
        self.right.append(self.detail)
        self.right.append(self.paused_bar)
        # Nenhum lado encolhe abaixo do mínimo: senão a divisória cortaria botões do detalhe.
        paned = Gtk.Paned(
            start_child=left,
            end_child=self.right,
            resize_end_child=False,
            shrink_start_child=False,
            shrink_end_child=False,
            vexpand=True,
        )
        paned.add_tick_callback(_place_divider)
        layout = Adw.ToolbarView(content=paned)
        layout.add_top_bar(self._build_header())
        self.ca_banner = Adw.Banner(button_label=tr("Copiar comando de instalação"))
        self.ca_banner.connect("button-clicked", lambda _banner: self._copy_ca_command())
        layout.add_top_bar(self.ca_banner)
        self.access_banner = Adw.Banner(button_label=tr("Liberar este endereço"))
        self.access_banner.connect("button-clicked", lambda _banner: self._allow_refused_client())
        self.refused_client = ""
        layout.add_top_bar(self.access_banner)
        layout.add_bottom_bar(self._build_bottom())
        self.toasts = Adw.ToastOverlay(child=layout)
        self.set_content(self.toasts)
        # Janela média (abaixo de 1280 px): as origens recolhem e passam a abrir por cima da
        # lista, a coluna Tipo sai e a bancada empilha. Estreita (abaixo de 1000 px): lista e
        # detalhe viram páginas, com "‹ Requisições" para voltar.
        self.narrow = False
        self.paged = False
        self.page = "list"
        self.set_size_request(900, 560)
        for condition, paged in (("max-width: 1280sp", False), ("max-width: 1000sp", True)):
            breakpoint = Adw.Breakpoint.new(Adw.BreakpointCondition.parse(condition))
            breakpoint.connect("apply", lambda _b, paged=paged: self._set_layout(True, paged))
            breakpoint.connect("unapply", lambda _b: self._set_layout(False, False))
            self.add_breakpoint(breakpoint)

    def _set_layout(self, narrow: bool, paged: bool) -> None:
        self.narrow, self.paged = narrow, paged
        for browser in self.sessions.values():
            self._fit(browser)
        vertical = Gtk.Orientation.VERTICAL if narrow else Gtk.Orientation.HORIZONTAL
        self.detail.bench.set_orientation(vertical)
        self._show_page("list")

    def _fit(self, browser: FlowBrowser) -> None:
        browser.split.set_collapsed(self.narrow)
        browser.split.set_show_sidebar(not self.narrow)
        browser.set_compact(self.narrow)

    def _show_page(self, page: str = "") -> None:
        """Na janela estreita, só a lista ou só o detalhe; nas outras, os dois lado a lado.

        Sem requisições o detalhe some: o estado vazio ocupa a janela.
        """
        self.page = page or self.page
        has_rows = bool(self.tabs.get_selected_page() and self.browser.items)
        detail_page = self.paged and self.page == "detail" and has_rows
        self.left.set_visible(not detail_page)
        self.right.set_visible(has_rows and (detail_page or not self.paged))
        self.back_button.set_visible(detail_page)

    def _open_paused(self, browser: FlowBrowser) -> None:
        browser.select(browser.paused_strip.flow_id)
        self._open_detail()

    def _back_to_list(self) -> None:
        self._show_page("list")
        self.browser.list.grab_focus()

    def _open_detail(self) -> None:
        if self.paged and self.browser.current():
            self._show_page("detail")

    def _on_list_click(self, rows: Gtk.Widget, x: float, y: float) -> None:
        """Na janela estreita, um clique numa linha (não no cabeçalho) abre o detalhe."""
        widget = rows.pick(x, y, Gtk.PickFlags.DEFAULT) if self.paged else None
        while widget is not None and widget.get_css_name() != "row":
            widget = widget.get_parent()
        if widget is not None:  # depois que a lista tiver selecionado a linha clicada
            GLib.idle_add(lambda: self._open_detail() or GLib.SOURCE_REMOVE)

    def _action(self, name: str, handler: Callable[[], None]) -> Gio.SimpleAction:
        action = Gio.SimpleAction.new(name, None)
        action.connect("activate", lambda *_: handler())
        self.add_action(action)
        return action

    def _setting_toggle(
        self,
        label: str,
        tooltip: str,
        read: Callable[[Settings], bool],
        write: Callable[[Settings, bool], Settings],
    ) -> Gtk.ToggleButton:
        """Botão que liga/desliga uma ferramenta e acompanha as configurações."""
        button = Gtk.ToggleButton(
            label=label,
            tooltip_text=tooltip,
            active=read(self.settings),
            css_classes=["flat", "gt-tool"],
        )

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
        self.title_widget = Adw.WindowTitle(title=tr("Shunt"), subtitle=tr("proxy iniciando…"))
        header = Adw.HeaderBar(title_widget=self.title_widget)
        self.record_button = Gtk.ToggleButton(
            icon_name="media-record-symbolic",
            active=True,
            css_classes=["flat", "gt-tool"],
            tooltip_text=tr("Gravando — clique para pausar"),
        )
        # Nome fixo para o leitor de tela; ligado ou não é o estado do botão (a dica muda).
        self.record_button.update_property([Gtk.AccessibleProperty.LABEL], [tr("Gravar")])
        self.record_button.connect("toggled", self._on_record_toggled)
        clear = Gtk.Button(
            icon_name="edit-clear-all-symbolic",
            tooltip_text=tr("Limpar a sessão"),
            action_name="win.clear",
        )
        for widget in (
            self.record_button,
            clear,
            self._setting_toggle(
                tr("Throttle"),
                tr("Simular rede lenta"),
                lambda s: s.throttle.enabled,
                lambda s, on: replace(s, throttle=replace(s.throttle, enabled=on)),
            ),
            self._build_breakpoints(),
            self._setting_toggle(
                "SSL",
                tr("Interceptar HTTPS (SSL Proxying)"),
                lambda s: s.ssl.enabled,
                lambda s, on: replace(s, ssl=replace(s.ssl, enabled=on)),
            ),
        ):
            header.pack_start(widget)

        self._action("find", self._focus_search)
        self._action("clear", self.clear)
        # O diálogo de atalhos é do libadwaita 1.8; antes dele, o item não aparece.
        help_section = (("shortcuts",),) if hasattr(Adw, "ShortcutsDialog") else ()
        if help_section:
            self._action("shortcuts", self._open_shortcuts)
        actions = (
            (tr("Nova sessão"), "new-session", lambda: self._show_session(self.new_session())),
            (tr("Abrir sessão…"), "open", self._open_session),
            (tr("Salvar sessão…"), "save", lambda: self._save_session(only_selected=False)),
            (tr("Exportar selecionadas…"), "export-selected", lambda: self._save_session(True)),
            (tr("Exportar gráfico…"), "export-chart", self._export_chart),
            (tr("Nova requisição…"), "compose", self._open_compose),
            (tr("Configurações…"), "settings", self._open_settings),
            (tr("Perfis…"), "profiles", self._open_profiles),
            (tr("Importar configurações…"), "import-settings", self._import_settings),
            (tr("Exportar configurações…"), "export-settings", self._export_settings),
            (tr("Salvar…"), "save-ca", self._save_ca),
            (tr("Importar…"), "import-ca", self._import_ca),
            (tr("Copiar comando de instalação"), "ca", self._copy_ca_command),
            (tr("Gerar um novo…"), "reset-ca", self._reset_ca),
            (tr("Conexões ativas…"), "connections", self._open_connections),
            (tr("Log de erros…"), "error-log", self._open_error_log),
            (tr("Endereços desta máquina…"), "addresses", self._open_addresses),
        )
        for _label, name, handler in actions:
            self._action(name, handler)
        labels = {name: label for label, name, _handler in actions}
        labels |= {
            "system-proxy": tr("Usar como proxy do sistema (GNOME)"),
            "shortcuts": tr("Atalhos de teclado"),
        }
        system = ("system-proxy",) if self.system_proxy else ()
        if self.system_proxy:
            toggle = Gio.SimpleAction.new_stateful(
                "system-proxy", None, GLib.Variant.new_boolean(False)
            )
            toggle.connect("activate", self._on_system_proxy)
            self.add_action(toggle)
        # Agrupado como no GNOME: sessão, configuração, sistema e ajuda.
        menu = build_menu(
            (
                ("new-session", "open", "save", "export-selected", "export-chart", "compose"),
                (
                    "settings",
                    "profiles",
                    (tr("Importar e exportar"), ("import-settings", "export-settings")),
                ),
                (
                    (tr("Certificado raiz"), ("save-ca", "import-ca", "ca", "reset-ca")),
                    (tr("Diagnóstico"), ("connections", "error-log", "addresses")),
                    *system,
                ),
                *help_section,
            ),
            labels,
        )
        header.pack_end(
            Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu, tooltip_text=tr("Menu"))
        )
        header.pack_end(
            Gtk.Button(
                icon_name="document-edit-symbolic",
                action_name="win.compose",
                tooltip_text=tr("Nova requisição"),
            )
        )
        # O número em pontos, a palavra no texto, como nos valores ao vivo da família.
        self.paused_count = Dots(12)
        self.paused_word = Gtk.Label()
        paused_content = Gtk.Box(spacing=6)
        paused_content.append(self.paused_count)
        paused_content.append(self.paused_word)
        self.paused_button = Gtk.Button(
            child=paused_content,
            visible=False,
            css_classes=["accent"],
            tooltip_text=tr("Ir para a requisição pausada, que espera por você"),
        )
        self.paused_button.connect("clicked", lambda _b: self._show_next_paused())
        header.pack_end(self.paused_button)
        return header

    def _build_breakpoints(self) -> Gtk.Widget:
        """O alternador das localizações configuradas e, na seta, o breakpoint por filtro."""
        toggle = self._setting_toggle(
            tr("Breakpoints"),
            tr("Pausar nas localizações configuradas"),
            lambda s: s.breakpoints.enabled,
            lambda s, on: replace(s, breakpoints=replace(s.breakpoints, enabled=on)),
        )
        self.breakpoint_entry = Gtk.Entry(placeholder_text=BREAKPOINT_EXAMPLE, width_chars=34)
        self.breakpoint_entry.connect("activate", self._on_breakpoint)
        self.breakpoint_entry.update_property(
            [Gtk.AccessibleProperty.LABEL, Gtk.AccessibleProperty.DESCRIPTION],
            [BREAKPOINT_TITLE, BREAKPOINT_HINT],
        )
        content = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            spacing=6,
            margin_top=12,
            margin_bottom=12,
            margin_start=12,
            margin_end=12,
        )
        content.append(Gtk.Label(label=BREAKPOINT_TITLE, xalign=0, css_classes=["heading"]))
        content.append(self.breakpoint_entry)
        content.append(
            Gtk.Label(
                label=BREAKPOINT_HINT, xalign=0, wrap=True, css_classes=["caption", "gt-secondary"]
            )
        )
        self.breakpoint_filter = Gtk.MenuButton(
            icon_name="pan-down-symbolic",
            popover=Gtk.Popover(child=content),
            tooltip_text=BREAKPOINT_TITLE,
            css_classes=["flat"],
        )
        box = Gtk.Box()
        box.append(toggle)
        box.append(self.breakpoint_filter)
        return box

    def _show_subtitle(self) -> None:
        address = tr("proxy em {host}:{port}").format(host=self.host, port=self.port)
        recording = self.record_button.get_active()
        self.title_widget.set_subtitle(
            address if recording else tr("gravação pausada · {address}").format(address=address)
        )

    def _show_next_paused(self) -> None:
        """Leva à próxima requisição pausada, começando pela sessão aberta."""
        current = self.browser.current()
        here = self.current_session()
        order = [here, *(number for number in self.sessions if number != here)]
        for number in order:
            flow_id = self.sessions[number].next_paused(current.id if current else "")
            if flow_id:
                self._show_session(number)
                self.sessions[number].select(flow_id)
                self._open_detail()
                return

    def _build_flow_bar(self) -> Gtk.Widget:
        self.resume_button = Gtk.Button(
            label=tr("Continuar"),
            css_classes=["suggested-action"],
            tooltip_text=tr("Aplica a edição e libera o flow pausado"),
        )
        self.resume_button.connect("clicked", lambda _b: self._resume())
        self.kill_button = Gtk.Button(label=tr("Descartar"), css_classes=["destructive-action"])
        self.kill_button.connect("clicked", lambda _b: self._kill())
        self.release_button = Gtk.Button(
            label=tr("Sem editar"), tooltip_text=tr("Libera o flow pausado ignorando as edições")
        )
        self.release_button.connect("clicked", lambda _b: self._release_unchanged())
        self.replay_button = Gtk.Button(
            label=tr("Reenviar"), tooltip_text=tr("Envia a requisição como está no editor")
        )
        self.replay_button.connect("clicked", lambda _b: self.replay())

        for _label, name, handler in self.actions.simple():
            self._action(name, handler)
        for rule in RULES:  # com estado: o menu marca as regras que já existem
            toggle = Gio.SimpleAction.new_stateful(rule.name, None, GLib.Variant.new_boolean(False))
            toggle.connect(
                "activate", lambda _a, _p, name=rule.name: self.actions.toggle_rule(name)
            )
            self.add_action(toggle)
        # O mesmo menu abre no botão "⋮" e no clique direito de uma requisição; o das
        # origens só tem o que faz sentido para um host ou uma pasta.
        labels = self.actions.labels()
        self.flow_menu = menu = build_menu(FLOW_MENU, labels)
        self.origin_menu = build_menu(ORIGIN_MENU, labels)
        # Primeira linha: o que está aberto e o que dá para fazer com ele.
        self.flow_status = Gtk.Label(valign=Gtk.Align.CENTER)
        self.flow_title = Gtk.Label(
            xalign=0, hexpand=True, ellipsize=Pango.EllipsizeMode.MIDDLE, css_classes=["heading"]
        )
        title = Gtk.Box(spacing=6, margin_top=12, margin_start=12, margin_end=12)
        self.back_button = Gtk.Button(
            child=Adw.ButtonContent(icon_name="go-previous-symbolic", label=tr("Requisições")),
            visible=False,
            css_classes=["flat"],
        )
        self.back_button.connect("clicked", lambda _b: self._back_to_list())
        for widget in (
            self.back_button,
            self.flow_status,
            self.flow_title,
            Gtk.MenuButton(
                icon_name="view-more-symbolic", menu_model=menu, tooltip_text=tr("Mais ações")
            ),
            self.replay_button,
        ):
            title.append(widget)
        # O que fazer com uma requisição pausada fica numa barra própria, embaixo do detalhe:
        # na linha do título, os três botões espremiam o nome da requisição.
        self.paused_label = Gtk.Label(xalign=0, ellipsize=Pango.EllipsizeMode.END)
        self.paused_bar = Gtk.ActionBar(revealed=False)
        self.paused_bar.pack_start(self.paused_label)
        for button in (self.resume_button, self.release_button, self.kill_button):
            self.paused_bar.pack_end(button)
        # Segunda linha: o que aconteceu em palavras, com o tempo e o tamanho em pontos.
        self.headline = self._build_headline()
        # Terceira linha: as abas, que rolam de lado em vez de alargar a janela.
        self.detail.tabs.set_margin_start(12)
        self.detail.tabs.set_margin_end(12)
        self.detail.tabs.set_margin_top(6)
        bar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_bottom=6)
        bar.append(title)
        bar.append(self.headline)
        bar.append(self.detail.tabs)
        return bar

    def _build_headline(self) -> Gtk.Widget:
        self.headline_lead = Gtk.Label(css_classes=["gt-display", "gt-headline"])
        self.headline_emphasis = Gtk.Label(css_classes=["gt-display", "gt-headline", "gt-emphasis"])
        self.headline_sentence = Gtk.Label(
            xalign=0,
            wrap=True,
            natural_wrap_mode=Gtk.NaturalWrapMode.WORD,
            css_classes=["gt-secondary"],
        )
        self.headline_time, self.headline_time_unit = (
            Dots(18),
            Gtk.Label(css_classes=["gt-secondary"]),
        )
        self.headline_size, self.headline_size_unit = (
            Dots(18),
            Gtk.Label(css_classes=["gt-secondary"]),
        )
        words = Gtk.Box(spacing=8, valign=Gtk.Align.END)
        words.append(self.headline_lead)
        words.append(self.headline_emphasis)
        metrics = Gtk.Box(spacing=16, halign=Gtk.Align.END, valign=Gtk.Align.END, hexpand=True)
        self.headline_metrics: list[Gtk.Box] = []
        for value, unit in (
            (self.headline_time, self.headline_time_unit),
            (self.headline_size, self.headline_size_unit),
        ):
            metric = Gtk.Box(spacing=4, valign=Gtk.Align.END)
            metric.append(value)
            metric.append(unit)
            metrics.append(metric)
            self.headline_metrics.append(metric)
        top = Gtk.Box(spacing=12)
        top.append(words)
        top.append(metrics)
        box = Gtk.Box(
            orientation=Gtk.Orientation.VERTICAL,
            spacing=2,
            margin_start=12,
            margin_end=12,
            margin_top=6,
        )
        box.append(top)
        box.append(self.headline_sentence)
        return box

    def _show_headline(self, row: FlowRow) -> None:
        words = headline(row.status, row.intercepted)
        self.headline_lead.set_label(words.lead)
        self.headline_lead.set_visible(bool(words.lead))
        self.headline_emphasis.set_label(words.emphasis)
        tone = tone_of(row)
        self.headline_emphasis.set_css_classes(
            ["gt-display", "gt-headline", "gt-emphasis", *([tone] if tone else [])]
        )
        self.headline_sentence.set_label(words.sentence)
        self.headline_sentence.set_visible(bool(words.sentence))
        time_metric, size_metric = self.headline_metrics
        time_metric.set_visible(row.duration_ms is not None)
        if row.duration_ms is not None:
            seconds = row.duration_ms >= 1000
            value = f"{row.duration_ms / 1000:.1f}" if seconds else str(row.duration_ms)
            self.headline_time.set_property("text", value)
            self.headline_time_unit.set_label("s" if seconds else "ms")
        size_metric.set_visible(row.size > 0)
        if row.size:
            number, unit = split_size(row.size)
            self.headline_size.set_property("text", number)
            self.headline_size_unit.set_label(unit)

    def _build_bottom(self) -> Gtk.Widget:
        # O rodapé só existe enquanto há um problema a mostrar: o caminho da CA está no
        # estado vazio e no menu, e o breakpoint por filtro, na seta do botão Breakpoints.
        self.status = Gtk.Label(
            xalign=0,
            ellipsize=Pango.EllipsizeMode.END,
            hexpand=True,
            margin_top=6,
            margin_bottom=6,
            margin_start=12,
            margin_end=12,
            visible=False,
            css_classes=["warning"],
        )
        return self.status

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
        empty = EmptyState(
            f"{self.host}:{self.port}",
            lambda: self.copy(f"{self.host}:{self.port}", tr("Endereço do proxy copiado")),
            self._copy_ca_command,
            lambda: self.record_button.set_active(True),
            bool(self.system_proxy),
        )
        empty.set_recording(self.record_button.get_active())
        browser = FlowBrowser(
            self.refresh_detail, self._set_engine_filter, empty, self.flow_menu, self.origin_menu
        )
        self._fit(browser)
        strip = browser.paused_strip
        strip.open_button.connect("clicked", lambda _b: self._open_paused(browser))
        strip.continue_button.connect(
            "clicked", lambda _b: self.run(lambda: self.engine.resume_unchanged(strip.flow_id))
        )
        click = Gtk.GestureClick(propagation_phase=Gtk.PropagationPhase.CAPTURE)
        click.connect("released", lambda _g, _n, x, y: self._on_list_click(browser.list, x, y))
        browser.list.add_controller(click)
        browser.list.connect("activate", lambda *_: self._open_detail())  # Enter ou clique duplo
        browser.has_focus_rules = bool(self.settings.view.focused)
        self._configure_columns(browser)
        self.sessions[number] = browser
        self.tabs.append(browser).set_title(title or tr("Sessão {number}").format(number=number))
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
        self._show_session_state()

    def _show_session_state(self) -> None:
        """Mostra ou esconde o detalhe (ver _show_page) e conta as pausadas."""
        self._show_page()
        paused = sum(browser.paused_count() for browser in self.sessions.values())
        self.paused_count.set_property("text", str(paused))
        self.paused_word.set_label(tr("pausada") if paused == 1 else tr("pausadas"))
        self.paused_button.update_property(
            [Gtk.AccessibleProperty.LABEL],
            [tr("1 pausada") if paused == 1 else tr("{paused} pausadas").format(paused=paused)],
        )
        self.paused_button.set_visible(paused > 0)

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
        self._show_session_state()

    def _on_removed(self, flow_ids: set[str]) -> None:
        for browser in self.sessions.values():
            browser.remove_flows(flow_ids)
        self._show_session_state()

    def _on_record_toggled(self, button: Gtk.ToggleButton) -> None:
        self.engine.recording = button.get_active()
        button.set_tooltip_text(
            tr("Gravando — clique para pausar")
            if button.get_active()
            else tr("Pausado — clique para gravar")
        )
        self._show_subtitle()
        for browser in self.sessions.values():
            if isinstance(browser.empty_state, EmptyState):
                browser.empty_state.set_recording(button.get_active())

    def clear(self) -> None:
        """Limpa a sessão aberta; pergunta antes se isso jogaria fora uma pausa ou uma nota."""
        rows = [item.row for item in self.browser.items.values()]
        paused = sum(row.intercepted for row in rows)
        notes = sum(bool(row.notes) for row in rows)
        session = self.current_session()

        def clear_now() -> None:
            # As remoções voltam por on_removed, na ordem certa em relação às linhas.
            self.run(lambda: self.engine.clear(session))

        if not paused and not notes:
            clear_now()
            return
        lost = []
        if paused:
            lost.append(
                tr("1 requisição pausada")
                if paused == 1
                else tr("{paused} requisições pausadas").format(paused=paused)
            )
        if notes:
            lost.append(tr("1 nota") if notes == 1 else tr("{notes} notas").format(notes=notes))
        dialog = Adw.AlertDialog(
            heading=tr("Limpar a sessão?"),
            body=tr("A sessão tem {join}. Limpar descarta tudo, sem desfazer.").format(
                join=tr(" e ").join(lost)
            ),
        )
        dialog.add_response("cancel", tr("Cancelar"))
        dialog.add_response("clear", tr("Limpar"))
        dialog.set_response_appearance("clear", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.connect("response", lambda _dialog, response: response == "clear" and clear_now())
        dialog.present(self)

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
        browser = self.sessions[session]
        browser.set_loading(f"Abrindo {path.name}…")

        def loaded(count: int) -> None:
            browser.set_loading("")
            self._show_session(session)
            self.toast(
                tr("{count} requisições carregadas de {name}").format(count=count, name=path.name)
            )

        def failed() -> None:
            self.tabs.close_page(self.tabs.get_page(self.sessions[session]))

        self.in_background(lambda: self.engine.load_session(path, session), loaded, failed)

    def _open_session(self) -> None:
        self.choose_file(False, "", self._load_session_file)

    def _save_session(self, only_selected: bool) -> None:
        only = {row.id for row in self.browser.selected_rows()} if only_selected else None
        if only_selected and not only:
            self.toast(tr("Nenhuma requisição selecionada"))
            return
        session = self.current_session()
        # .har abre em qualquer ferramenta; .csv é um resumo; o resto é o formato do mitmproxy.
        self.choose_file(
            True,
            "sessao.har",
            lambda path: self.toast(
                tr("{save_session} requisições salvas em {name}").format(
                    save_session=self.engine.save_session(path, only, session), name=path.name
                )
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
        name = f"shunt-{datetime.now():%Y%m%d%H%M}.{config.file_format}"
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
        # Continuar, Sem editar e Descartar só aparecem enquanto há o que liberar.
        for button in (self.resume_button, self.kill_button, self.release_button):
            button.set_sensitive(paused)
        self.paused_bar.set_revealed(paused)
        self.replay_button.set_sensitive(bool(row))
        item = browser.items.get(row.id) if row else None
        self.flow_status.set_visible(item is not None)
        self.headline.set_visible(item is not None)
        if item is not None and row is not None:
            self.flow_status.set_label(item.status)
            self.flow_status.set_css_classes(list(item.pill_classes))
            self.flow_title.set_label(f"{row.method} {row.host.removeprefix('https://')}{row.path}")
            self._show_headline(row)
        elif len(selected) > 1:
            self.flow_title.set_label(
                tr("{len} requisições selecionadas").format(len=len(selected))
            )
        else:
            self.flow_title.set_label(
                tr("{valor}: nenhuma selecionada").format(
                    valor=browser.scope().label or ALL_ORIGINS
                )
            )
        self.flow_title.set_tooltip_text(self.flow_title.get_label())
        available = self.actions.availability(bool(row), bool(node), len(selected))
        available["export-selected"] = bool(selected)
        for name, enabled in available.items():
            action = self.lookup_action(name)
            if isinstance(action, Gio.SimpleAction):
                action.set_enabled(enabled)
        self.actions.sync_rule_states()
        detail = None
        if row:
            try:
                detail = self.engine.detail(row.id, self.detail.view(), self.detail.side())
            except KeyError:
                detail = None  # descartado pelo limite de gravação neste instante
        summary = ""
        if detail is None and len(selected) > 1:
            summary = tr("{len} requisições selecionadas").format(len=len(selected))
        elif detail is None:
            # Sem nada selecionado, o detalhe resume o que a lista mostra (origem ou sessão).
            summary = summary_of(node or browser.scope())
        self.detail.display(detail, keep_edits, summary)
        # Uma requisição sozinha é mostrada no contexto das que estão visíveis.
        charted = selected if len(selected) > 1 else browser.visible_rows()
        self.detail.chart.set_rows(charted, row.id if row else "")
        if paused and detail:
            self.detail.focus_side("response" if detail.response else "request")
            side = tr("resposta") if detail.response else tr("requisição")
            self.paused_label.set_label(tr("Pausada na {side}").format(side=side))

    def run(self, action: Callable[[], object]) -> bool:
        """Roda uma ação; erro vira aviso na tela em vez de sumir no terminal."""
        try:
            action()
            return True
        except (ValueError, OSError) as error:
            self.toast(str(error))
        except Exception as error:
            log.exception("Falha inesperada")
            self.toast(tr("Falha inesperada: {error}").format(error=error))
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

        threading.Thread(target=worker, name="shunt-tarefa", daemon=True).start()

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
            self.toast(
                tr("Só corpos AMF ou Protobuf com descritor são editáveis aqui: {error}").format(
                    error=error
                )
            )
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

        form_dialog(self, "Editar Protobuf", scrolled(view), tr("Aplicar"), apply)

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

    def replay(self) -> None:
        row = self.browser.current()
        request = self.detail.request
        if row and self.run(
            lambda: self.engine.replay(row.id, request.text(), body=request.body_override)
        ):
            self.toast(tr("Requisição reenviada"))

    def _save_notes(self, notes: str) -> None:
        row = self.browser.current()
        if row and self.run(lambda: self.engine.set_notes(row.id, notes)):
            self.detail.notes.get_buffer().set_modified(False)
            self.toast(tr("Nota salva"))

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

        form_dialog(self, tr("Nova requisição"), scrolled(view), tr("Enviar"), send)

    def _open_shortcuts(self) -> None:
        dialog = Adw.ShortcutsDialog()
        section = Adw.ShortcutsSection()
        for action, (keys, title) in SHORTCUTS.items():
            if self.lookup_action(action.removeprefix("win.")) is not None:
                section.add(Adw.ShortcutsItem(title=title, accelerator=keys))
        dialog.add(section)
        dialog.present(self)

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
            return tr("Aplicado, mas não foi salvo: {error}").format(error=error)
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
        self.actions.sync_rule_states()

    def _import_settings(self) -> None:
        def load(path: Path) -> None:
            error = self.apply_settings(settings_store.load(path))
            self.toast(error or tr("Configurações importadas de {name}").format(name=path.name))

        self.choose_file(False, "", load)

    def _export_settings(self) -> None:
        def write(path: Path) -> None:
            settings_store.save(path, self.settings)
            self.toast(tr("Configurações exportadas para {name}").format(name=path.name))

        self.choose_file(True, "shunt-config.json", write)

    # --- breakpoint, certificado, proxy do sistema, status ----------------------

    def _on_breakpoint(self, entry: Gtk.Entry) -> None:
        expression = entry.get_text()
        if self.run(lambda: self.engine.set_breakpoint(expression)):
            entry.remove_css_class("error")
            active = bool(expression.strip())
            self.toast(tr("Breakpoint ativo") if active else tr("Breakpoint desligado"))
            # Com o campo dentro do popover, a seta é quem mostra que há um filtro valendo.
            if active:
                self.breakpoint_filter.add_css_class("gt-on")
            else:
                self.breakpoint_filter.remove_css_class("gt-on")
            self.breakpoint_filter.set_tooltip_text(
                tr("Pausando em: {strip}").format(strip=expression.strip())
                if active
                else BREAKPOINT_TITLE
            )
            self.breakpoint_filter.popdown()
        else:
            entry.add_css_class("error")

    def _on_client_refused(self, address: str) -> None:
        """Outra máquina tentou usar o proxy: pergunta, como o Charles, se pode liberar."""
        self.refused_client = address
        self.access_banner.set_title(
            tr("{address} tentou usar o proxy e foi recusado pelo controle de acesso.").format(
                address=address
            )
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
                tr(
                    "{host} recusou o certificado do proxy, então nada dele aparece na "
                    "lista. Instale a CA do Shunt no sistema (uma vez) e reinicie o "
                    "navegador."
                ).format(host=host)
            )
            self.ca_banner.set_revealed(True)

    def _copy_ca_command(self) -> None:
        self.ca_banner_dismissed = True
        self.ca_banner.set_revealed(False)
        self.copy(
            CA_INSTALL_COMMAND, tr("Comando copiado: cole num terminal e reinicie o navegador")
        )

    def _save_ca(self) -> None:
        """PEM (.pem/.crt), DER (.cer/.der) ou PKCS#12 com a chave (.p12/.pfx, pede senha)."""

        def export(path: Path, password: str = "") -> None:
            export_root(CA_DIRECTORY, path, password)
            self.toast(tr("Certificado salvo em {name}").format(name=path.name))

        def write(path: Path) -> None:
            if path.suffix.lower() not in (".p12", ".pfx"):
                export(path)
                return
            entry = Gtk.PasswordEntry(show_peek_icon=True)
            dialog = Adw.AlertDialog(
                heading=tr("Senha do arquivo PKCS#12"),
                body=tr(
                    "O arquivo leva a chave privada do certificado raiz: proteja-o com uma senha."
                ),
                extra_child=entry,
            )
            dialog.add_response("cancel", tr("Cancelar"))
            dialog.add_response("save", tr("Salvar"))
            dialog.set_response_appearance("save", Adw.ResponseAppearance.SUGGESTED)
            dialog.connect(
                "response",
                lambda _d, response: (
                    response == "save" and self.run(lambda: export(path, entry.get_text()))
                ),
            )
            dialog.present(self)

        self.choose_file(True, "shunt-ca.pem", write)

    def _import_ca(self) -> None:
        """Troca a CA por uma de fora (chave + certificado em PEM), para compartilhar no time."""

        def install(path: Path) -> None:
            install_root_certificate(path, CA_DIRECTORY)
            self.toast(tr("Certificado raiz importado; feche e abra o Shunt para usá-lo"))

        self.choose_file(False, "", install)

    def _reset_ca(self) -> None:
        dialog = Adw.AlertDialog(
            heading=tr("Gerar novo certificado raiz?"),
            body=tr(
                "O certificado atual é apagado e outro é criado na próxima vez que o "
                "Shunt abrir. Você terá de instalar o novo no sistema e nos aparelhos."
            ),
        )
        dialog.add_response("cancel", tr("Cancelar"))
        dialog.add_response("reset", tr("Apagar o atual"))
        dialog.set_response_appearance("reset", Adw.ResponseAppearance.DESTRUCTIVE)

        def on_response(_dialog: Adw.AlertDialog, response: str) -> None:
            if response == "reset" and self.run(
                lambda: [file.unlink() for file in CA_DIRECTORY.glob("mitmproxy-ca*")]
            ):
                self.toast(tr("Certificado apagado; feche e abra o Shunt para gerar o novo"))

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
            tr("O sistema agora usa o Shunt como proxy")
            if self.system_proxy.enabled
            else tr("Proxy do sistema restaurado")
        )

    def _show_text(self, title: str, text: str) -> None:
        view = text_view(editable=False)
        view.get_buffer().set_text(text)
        form_dialog(self, title, scrolled(view), "", lambda: None)

    def _focus_search(self) -> None:
        self.browser.search.grab_focus()

    def _open_addresses(self) -> None:
        """Os IPs para configurar outro aparelho (o "Local IP Address" do Charles)."""
        addresses = "\n".join(f"{address}:{self.port}" for address in local_addresses())
        only_local = self.host in ("127.0.0.1", "localhost", "::1")
        hint = (
            tr(
                "\n\nO proxy está aceitando só esta máquina. Para outros aparelhos, abra com "
                "--listen-host 0.0.0.0 e libere o IP deles no Controle de acesso."
            )
            if only_local
            else tr(
                "\n\nNo aparelho, use um destes como proxy HTTP e abra http://mitm.it para "
                "instalar o certificado."
            )
        )
        self._show_text(
            tr("Endereços desta máquina"), (addresses or tr("Nenhum endereço de rede.")) + hint
        )

    def _export_chart(self) -> None:
        def write(path: Path) -> None:
            self.detail.chart.export_png(path)
            self.toast(tr("Gráfico salvo em {name}").format(name=path.name))

        self.choose_file(True, "grafico.png", write)

    def _open_connections(self) -> None:
        self.run(
            lambda: self._show_text(
                tr("Conexões ativas"),
                "\n".join(self.engine.active_connections()) or tr("Nenhuma conexão aberta agora."),
            )
        )

    def _open_error_log(self) -> None:
        entries = "\n".join(self.recent_problems.entries) or tr("Nenhum aviso ou erro até agora.")
        self._show_text(
            tr("Log de erros"),
            tr("{entries}\n\nLog completo: {log_file}").format(
                entries=entries, log_file=self.log_file
            ),
        )

    def toast(self, message: str) -> None:
        self.toasts.add_toast(Adw.Toast(title=message))

    def _show_status(self, message: str) -> None:
        self.status.set_label(message)
        self.status.set_tooltip_text(message)
        self.status.set_visible(bool(message))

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
        raise ValueError(
            tr("O arquivo precisa ter a chave privada e o certificado em PEM, juntos.")
        )
    ca_directory.mkdir(parents=True, exist_ok=True)
    for derived in ca_directory.glob("mitmproxy-ca*"):
        derived.unlink()
    target = ca_directory / "mitmproxy-ca.pem"
    target.write_text(content)
    target.chmod(0o600)


def _raise(error: BaseException) -> None:
    raise error
