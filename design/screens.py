"""Pranchas da janela principal: a janela real do app, semeada com um estado.

    .venv/bin/python design/screens.py                  # lista os estados
    .venv/bin/python design/screens.py padrao           # abre a janela nesse estado
    .venv/bin/python design/screens.py padrao --light   # força o tema (ou --dark)
    .venv/bin/python design/screens.py --shot PASTA     # grava um PNG de cada estado e sai

Para conferir acessibilidade: --high-contrast (como o alto contraste do GNOME) e
--large-text (texto a 150%, como "Texto grande" nas configurações de acessibilidade).

É a janela de verdade, com um proxy numa porta livre e a configuração numa pasta temporária
(a sua não é tocada). As requisições são inventadas: só o detalhe delas é de mentira.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

SANDBOX = Path(tempfile.mkdtemp(prefix="shunt-design-"))
os.environ["SHUNT_CONFIG"] = str(SANDBOX / "config.json")
os.environ["XDG_STATE_HOME"] = str(SANDBOX)
os.environ["XDG_CONFIG_HOME"] = str(SANDBOX)  # os perfis de verdade ficam fora disto
if "--high-contrast" in sys.argv:
    os.environ["ADW_DEBUG_HIGH_CONTRAST"] = "1"  # lido pelo libadwaita ao iniciar

import gi  # noqa: E402

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from guide import flow  # noqa: E402

from shunt.i18n import tr  # noqa: E402
from shunt.observability import RecentProblems  # noqa: E402
from shunt.proxy.engine import FlowDetail, FlowRow  # noqa: E402
from shunt.ui import app as app_module  # noqa: E402
from shunt.ui import window as window_module  # noqa: E402
from shunt.ui.window import Window  # noqa: E402

# número · estado → o que a prancha mostra (a ordem é a do catálogo de estados)
STATES = {
    "padrao": "1.1 · Janela principal · padrão: tráfego misto, uma requisição aberta",
    "conteudo": "1.1 · Janela principal · a bancada: requisição e resposta lado a lado",
    "vazio": "1.1 · Janela principal · vazio, primeira vez",
    "vazio-pausado": "1.1 · Janela principal · vazio com a gravação pausada",
    "sem-resultado": "1.1 · Janela principal · filtro sem resultado",
    "um": "1.1 · Janela principal · uma requisição",
    "muitos": "1.1 · Janela principal · muitos: 320 requisições, 60 hosts",
    "origem": "1.1 · Janela principal · uma origem escolhida",
    "sem-selecao": "1.1 · Janela principal · nada selecionado",
    "multipla": "1.1 · Janela principal · seleção múltipla",
    "pausada": "1.1 · Janela principal · requisição pausada, esperando por você",
    "avisos": "1.1 · Janela principal · avisos: certificado recusado, cliente barrado, problema",
    "breakpoint": "1.1 · Janela principal · breakpoint por filtro ativo, com o popover aberto",
    "menu-requisicao": "1.1 · Janela principal · clique direito numa requisição",
    "menu-origem": "1.1 · Janela principal · clique direito numa origem",
    "limpar": "1.1 · Janela principal · confirmação ao limpar",
    "media": "1.1 · Janela principal · janela média (1180): origens recolhidas, bancada empilhada",
    "estreita": "1.1 · Janela principal · janela no tamanho mínimo (900 × 560)",
    "estreita-detalhe": "1.1 · Janela principal · janela mínima com uma requisição aberta",
    "configuracoes": "2.1 · Configurações · página simples (Proxy)",
    "configuracoes-listas": "2.1 · Configurações · página com listas (Rewrite)",
    "configuracoes-erro": "2.1 · Configurações · valor recusado ao aplicar",
    "item": "2.2 · Editor de item · uma regra",
    "perfis": "2.3 · Perfis · três perfis salvos",
    "perfis-vazio": "2.3 · Perfis · nenhum perfil",
    "nova-requisicao": "2.4 · Nova requisição",
    "log": "2.5 · Texto · log de erros",
}
API, CDN, PAY = (
    "https://api.exemplo.com",
    "https://cdn.exemplo.com",
    "https://pagamentos.exemplo.com",
)
TELEMETRY, AUTH = "https://telemetria.exemplo.net", "http://auth.interno.exemplo.com:8443"
LONG_PATH = (
    "/v2/relatorios/exportacao-mensal-consolidada-de-todos-os-clientes-ativos-e-inativos-do-"
    "trimestre-fiscal/por-regiao/sudeste/sao-paulo/capital.csv?formato=csv&separador=%3B"
)
LONG_NOTE = (
    "o campo cpf vem com máscara; conferir com o time de cadastro se a API aceita só dígitos"
)
JS = "text/javascript"
TRAFFIC = [
    flow(0, "200", "POST", AUTH, "/oauth/token", size=1_840, duration_ms=212),
    flow(1, "200", "GET", API, "/v2/sessao", size=1_100, duration_ms=12),
    flow(2, "304", "GET", CDN, "/static/app.3f9c1b.js", JS, 0, 23),
    flow(3, "200", "GET", CDN, "/static/vendor.8821aa.js", JS, 1_240_000_000, 310),
    flow(4, "200", "GET", API, "/v2/pedidos?pagina=3", size=12_400, duration_ms=184),
    flow(5, "erro", "GET", TELEMETRY, "/collect", ""),
    flow(6, "200", "GET", API, "/v2/pedidos/88213", size=2_310, duration_ms=57),
    flow(
        7, "404", "GET", API, "/v2/clientes/9981/avatar.png", "image/png", 312, 41, color="amarelo"
    ),
    flow(8, "201", "POST", API, "/v2/pedidos/88213/itens", size=640, duration_ms=96),
    flow(9, "503", "POST", PAY, "/autorizar", size=98, duration_ms=30_012),
    flow(10, "422", "PATCH", API, "/v2/clientes/9981", size=410, duration_ms=29, notes=LONG_NOTE),
    flow(11, "204", "DELETE", API, "/v2/pedidos/88213/itens/4", "", 0, 22),
    flow(12, "erro", "GET", API, "/v2/estoque", "", color="vermelho"),
    flow(13, "", "GET", API, LONG_PATH, ""),
    flow(14, "", "POST", API, "/v2/pedidos", paused=True, notes="conferir o corpo"),
]
# Breakpoints ligados para a criação de pedidos (a requisição pausada é uma delas).
TRAFFIC = [replace(row, breakpoint=row.path.startswith("/v2/pedidos")) for row in TRAFFIC]
PAUSED, OPENED = "14", "7"
COOKIE = (
    "sessao=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjIwMjYtMTEifQ.eyJzdWIiOiI5OTgxIiwibm9tZS"
    "I6Ik1hcmlhIEZlcm5hbmRhIGRlIEFsYnVxdWVycXVlIFNhbnRvcyJ9.c2lnbmF0dXJl; Path=/; HttpOnly; Secure"
)


def traffic(state: str) -> list[FlowRow]:
    if state.startswith("vazio"):
        return []
    if state == "um":
        return TRAFFIC[1:2]
    if state == "sem-resultado":
        return TRAFFIC[:-1]  # uma pausada nunca é escondida pelo filtro
    if state == "muitos":
        statuses, methods = ("200", "200", "200", "304", "404", "500"), ("GET", "POST")
        return [
            flow(
                index,
                statuses[index % 6],
                methods[index % 2],
                f"https://servico-{index % 60:02d}.exemplo.com",
                f"/v{index % 3 + 1}/recurso/{index}",
                size=index * 37,
                duration_ms=index % 900,
            )
            for index in range(320)
        ]
    return TRAFFIC


def invented_detail(row: FlowRow) -> FlowDetail:
    """O detalhe de uma requisição inventada (o motor não a conhece)."""
    answered = bool(row.status) and row.status != "erro"
    status = "404 Not Found" if row.status == "404" else row.status
    response = (
        f"HTTP/2 {row.status}\ncontent-type: {row.content_type}\ncache-control: no-store\n"
        f"x-request-id: 7f3a9c1e-22b4-4c0a-9d11-5e0c8a1b7f42\nset-cookie: {COOKIE}\n\n"
        '{\n  "title": "Avatar não encontrado",\n'
        '  "detail": "O cliente 9981, Maria Fernanda de Albuquerque Santos, não tem avatar."\n}\n'
    )
    host = row.host.partition("//")[2]
    return FlowDetail(
        request=f"{row.method} {row.path} HTTP/2\nhost: {host}\naccept: */*\n",
        response=response if answered else "",
        pretty="",
        # As linhas do motor (engine._overview), na língua da interface.
        overview="".join(
            f"{label:<15}{value}\n"
            for label, value in (
                ("URL", f"{row.host}{row.path}"),
                (tr("Método"), row.method),
                (tr("Status"), status or "—"),
                (tr("Protocolo"), "HTTP/2.0"),
                (tr("Tipo"), row.content_type or "—"),
                (tr("Cliente"), "127.0.0.1:51844"),
                (tr("Servidor"), "203.0.113.20:443"),
            )
        ),
        websocket="",
        notes=row.notes,
        image=b"",
        amf=b"",
        timing=invented_timing(row.duration_ms) if answered else (),
    )


def invented_timing(total: int | None) -> tuple[tuple[str, int, int], ...]:
    """Fases plausíveis para uma conexão nova: um pouco de envio, conexão e TLS, a espera."""
    if not total:
        return ()
    cuts = [round(total * share) for share in (0.05, 0.25, 0.6, 0.95)]
    edges = [0, *cuts, total]
    keys = ("send", "connect", "tls", "wait", "receive")
    return tuple((key, edges[i], edges[i + 1]) for i, key in enumerate(keys))


def seed(window: Window, state: str) -> None:
    browser = window.browser
    window.engine.detail = lambda flow_id, _view, _side: invented_detail(browser.items[flow_id].row)
    for row in traffic(state):
        window._on_row(row)
    browser.selection.unselect_all()
    if state == "vazio-pausado":
        window.record_button.set_active(False)
    elif state in ("padrao", "estreita", "conteudo", "media", "estreita-detalhe"):
        browser.select(OPENED)
    elif state == "origem":
        browser.select("6")
        browser.reveal_origin()
    elif state == "multipla":
        for position in (3, 4, 5, 6):
            browser.selection.select_item(position, False)
    elif state == "sem-resultado":
        browser.search.set_text("graphql")
    elif state in ("pausada", "limpar"):
        browser.select(PAUSED)
    elif state == "avisos":
        window._on_tls_failed("pagamentos.exemplo.com")
        window._on_client_refused("192.168.0.37")
        window._show_status("Porta 8888 em uso por outro programa; o proxy está parado.")
    if state == "limpar":
        window.clear()
    if state == "menu-requisicao":
        browser.select(OPENED)
        window.actions.toggle_rule("focus-host")  # o menu mostra a regra já ligada
        browser._on_row_menu(browser.items[OPENED], browser.list, 320, 190)
    if state == "menu-origem":
        # Depois de a barra de origens montar as linhas (ela filtra num idle).
        origin = browser._root.folders[API]
        GLib.timeout_add(
            300, lambda: browser._on_origin_menu(origin, browser.tree, 60, 40) or GLib.SOURCE_REMOVE
        )
    if state == "breakpoint":
        window.breakpoint_entry.set_text("~d api.exemplo.com & ~q")
        window.breakpoint_entry.emit("activate")
        window.breakpoint_filter.popup()
    window.refresh_detail()
    window._show_session_state()
    if state in ("conteudo", "media", "estreita-detalhe"):
        window.detail.stack.set_visible_child_name("contents")
    if state == "estreita-detalhe":
        window._open_detail()
    if STATES[state].startswith("2."):
        open_dialog(window, state)


def open_dialog(window: Window, state: str) -> None:
    """Os diálogos, com as configurações cheias dos testes como dados bagunçados."""
    from shunt.core import profiles
    from shunt.ui.forms import ItemList
    from shunt.ui.settings_dialog import open_settings
    from tests.core.test_settings import FULL

    def widgets(root: Gtk.Widget, kind: type) -> list[Gtk.Widget]:
        found = [root] if isinstance(root, kind) else []
        child = root.get_first_child()
        while child is not None:
            found += widgets(child, kind)
            child = child.get_next_sibling()
        return found

    if state.startswith("configuracoes"):

        def refuse(_new: object) -> str:
            return "Porta 80 exige privilégios: escolha uma acima de 1024."

        apply = refuse if state.endswith("erro") else window.apply_settings
        open_settings(window, FULL, apply, "rewrite" if state.endswith("listas") else "proxy")
        if state.endswith("erro"):
            dialog = window.get_visible_dialog()
            next(b for b in widgets(dialog, Gtk.Button) if b.get_label() == "Aplicar").emit(
                "clicked"
            )
    elif state == "item":
        open_settings(window, FULL, window.apply_settings, "map_remote")
        lists = widgets(window.get_visible_dialog(), ItemList)
        next(found for found in lists if found.items)._edit(0)
    elif state.startswith("perfis"):
        if state == "perfis":
            for name in ("homologacao", "rede 3G lenta com perda", "so a API de pagamentos"):
                profiles.save(window_module.PROFILES_DIRECTORY, name, FULL)
        window._open_profiles()
    elif state == "nova-requisicao":
        window._open_compose()
    elif state == "log":
        window.recent_problems.entries.extend(
            [
                "19:02:11 AVISO pagamentos.exemplo.com recusou o certificado do proxy",
                "19:04:37 ERRO  Não consegui salvar /home/voce/.config/shunt/config.json: "
                "[Errno 28] Não há espaço disponível no dispositivo",
            ]
        )
        window._open_error_log()


def show(state: str, shot: Path | None) -> None:
    window_module.CONFIG_PATH = SANDBOX / "config.json"
    with socket.create_server(("127.0.0.1", 0)) as probe:
        port = probe.getsockname()[1]
    flags = Gio.ApplicationFlags.NON_UNIQUE
    app = Adw.Application(application_id="io.github.shunt.Screens", flags=flags)

    def activate(app: Adw.Application) -> None:
        if "--dark" in sys.argv or "--light" in sys.argv:
            dark = "--dark" in sys.argv
            scheme = Adw.ColorScheme.FORCE_DARK if dark else Adw.ColorScheme.FORCE_LIGHT
            Adw.StyleManager.get_default().set_color_scheme(scheme)
        app_module._load_styles()
        if "--large-text" in sys.argv:
            settings = Gtk.Settings.get_default()
            if settings is not None:
                settings.props.gtk_xft_dpi = int(96 * 1.5 * 1024)
        window = Window(app, "127.0.0.1", port, RecentProblems(), SANDBOX / "shunt.log")
        if os.environ.get("ALF_DEBUG"):
            manager = Adw.StyleManager.get_default()
            print(
                "dark", manager.get_dark(), "hc", manager.get_high_contrast(), sys.argv, flush=True
            )
        window.set_title(STATES[state])
        sizes = {"estreita": (900, 560), "estreita-detalhe": (900, 560), "media": (1180, 850)}
        window.set_default_size(*sizes.get(state, (1500, 850)))
        window.present()
        GLib.timeout_add(600, lambda: seed(window, state) or GLib.SOURCE_REMOVE)
        if shot is not None:
            GLib.timeout_add(2400, lambda: capture(window, shot / f"{state}.png"))

    app.connect("activate", activate)
    app.run([])


def capture(window: Window, path: Path) -> bool:
    snapshot = Gtk.Snapshot()
    Gtk.WidgetPaintable.new(window).snapshot(snapshot, window.get_width(), window.get_height())
    node = snapshot.to_node()
    if node is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        window.get_renderer().render_texture(node, None).save_to_png(str(path))
    os._exit(0)  # sem esperar o motor desligar: a janela é descartável


def main() -> None:
    args = [arg for arg in sys.argv[1:] if not arg.startswith("--")]
    if "--shot" in sys.argv:
        folder = Path(sys.argv[sys.argv.index("--shot") + 1]).resolve()
        flags = ("--dark", "--light", "--high-contrast", "--large-text")
        theme = [arg for arg in sys.argv if arg in flags]
        for state in STATES:  # um processo por estado: cada janela sobe o seu próprio proxy
            subprocess.run([sys.executable, __file__, state, "--one-shot", str(folder), *theme])
    elif "--one-shot" in sys.argv:
        show(args[0], Path(args[1]))
    elif args and args[0] in STATES:
        show(args[0], None)
    else:
        print("\n".join(f"{name:<15}{title}" for name, title in STATES.items()))


if __name__ == "__main__":
    main()
