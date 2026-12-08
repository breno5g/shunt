"""Abre a janela real e percorre os fluxos principais.

Precisa de um display, então só roda com `pytest -m gui` (no CI, sob xvfb).
"""

import base64
import http.client
import http.server
import socket
import struct
import threading
from collections.abc import Callable, Iterator
from dataclasses import fields, replace
from pathlib import Path
from typing import ClassVar

import pytest

gi = pytest.importorskip("gi")
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402
from google.protobuf import descriptor_pb2  # noqa: E402

from shunt.core.location import Location  # noqa: E402
from shunt.core.settings import AutoSave, Highlight, Protobuf, Settings, View  # noqa: E402
from shunt.i18n import tr  # noqa: E402
from shunt.observability import RecentProblems  # noqa: E402
from shunt.ui import window as window_module  # noqa: E402
from shunt.ui.detail import TREE_VIEW  # noqa: E402
from shunt.ui.forms import dataclass_form  # noqa: E402
from shunt.ui.window import Window  # noqa: E402

from ..core.test_settings import FULL  # noqa: E402

pytestmark = pytest.mark.gui

PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
)


class _Origin(http.server.BaseHTTPRequestHandler):
    seen: ClassVar[list[str]] = []
    posted: ClassVar[list[bytes]] = []

    def do_GET(self) -> None:
        self.seen.append(self.path)
        if self.path == "/img.png":
            body, content_type = PNG, "image/png"
        elif self.path == "/api/dois":
            body, content_type = b'{"ok":true,"segredo":"abacaxi"}', "application/json"
        else:
            body, content_type = b'{"ok":true}', "application/json"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        self.posted.append(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(204)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


def _serve() -> str:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Origin)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_port}"


statuses: list[int] = []
proxy_port = 0


def _get(url: str) -> None:
    def go() -> None:
        client = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=10)
        client.request("GET", url)
        response = client.getresponse()
        response.read()
        statuses.append(response.status)

    threading.Thread(target=go, daemon=True).start()


def _text(view: object) -> str:
    return view.get_buffer().props.text  # type: ignore[attr-defined]


def _close_dialog(win: Window) -> None:
    dialog = win.get_visible_dialog()
    assert dialog is not None, "nenhum diálogo abriu"
    dialog.force_close()


def _drive(
    steps: Callable[[Window], Iterator[None]],
    tmp_path: Path,
    session_file: Path | None = None,
    start_throttling: bool = False,
) -> None:
    """Roda `steps` dentro do laço do GTK; cada `yield` deixa a interface processar."""
    global proxy_port
    with socket.create_server(("127.0.0.1", 0)) as probe:
        proxy_port = probe.getsockname()[1]
    failure: list[BaseException] = []
    app = Adw.Application(
        application_id="io.github.shunt.Tests", flags=Gio.ApplicationFlags.NON_UNIQUE
    )

    def activate(app: Adw.Application) -> None:
        win = Window(
            app,
            "127.0.0.1",
            proxy_port,
            RecentProblems(),
            tmp_path / "shunt.log",
            session_file,
            start_throttling,
        )
        win.present()
        script = steps(win)

        def tick() -> bool:
            try:
                next(script)
                return True
            except StopIteration:
                pass
            except BaseException as error:
                failure.append(error)
            win.close()
            return False

        GLib.timeout_add(350, tick)

    app.connect("activate", activate)
    app.run(None)
    if failure:
        raise failure[0]


@pytest.fixture(autouse=True)
def isolated_config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(window_module, "CONFIG_PATH", tmp_path / "config.json")
    _Origin.seen = []
    _Origin.posted = []
    statuses.clear()


def test_every_settings_page_reads_back_what_it_shows() -> None:
    for spec in fields(Settings):
        section = getattr(FULL, spec.name)
        _form, read = dataclass_form(section)
        assert read() == section, spec.name


def test_browsing_filtering_and_inspecting(tmp_path: Path) -> None:
    a, b = _serve(), _serve()

    def steps(win: Window) -> Iterator[None]:
        browser, detail = win.browser, win.detail
        _get(f"{a}/um")
        yield
        _get(f"{a}/api/dois")
        yield
        _get(f"{b}/img.png")
        yield
        assert len(browser.items) == 3
        hosts = [node.name for node in browser._root.child_nodes()]
        assert hosts == [a, b]
        assert [n.name for n in browser._root.folders[a].child_nodes()] == ["um", "api"]

        api = next(i for i, item in browser.items.items() if item.row.path == "/api/dois")
        browser.select(api)  # abre host › api › dois na árvore
        yield
        current = browser.current()
        assert current is not None and current.id == api
        assert "200 OK" in detail.overview.text
        assert [key for key, *_ in detail.ruler.phases][-2:] == ["wait", "receive"]
        assert '"segredo": "abacaxi"' in _text(detail.pretty)
        detail.select_view(TREE_VIEW)
        yield
        assert detail.pretty_stack.get_visible_child_name() == "tree"
        assert detail.tree.visible_names()[1:] == ["ok", "segredo"]
        detail.select_view("auto")
        yield

        # Escolher um host na barra de origens estreita a lista e resume o host no detalhe.
        host = browser._root.folders[a]
        assert (host.count, browser._root.count, host.terminal) == ("2", "3", False)
        host_position = browser._tree_position(host)
        assert host_position is not None
        browser.selection.unselect_all()
        browser.tree_selection.set_selected(host_position)
        yield
        assert browser.current() is None and len(browser.visible_rows()) == 2
        assert "Requisições    2" in detail.overview.text
        assert "Host" not in browser.visible_column_titles()
        # Sem requisição selecionada, as ações de host valem para a origem escolhida.
        focus = win.lookup_action("focus-host")
        replay = win.lookup_action("replay")
        assert focus is not None and focus.get_enabled()
        assert replay is not None and not replay.get_enabled()
        assert browser.origin_url(host) == a
        location = win.actions._location(host_only=True)
        assert location is not None and location.host == "127.0.0.1"
        assert browser.flow_popover is not None and browser.origin_popover is not None

        browser.search.set_text("naoexiste")
        yield
        yield
        assert browser.results.get_visible_child_name() == "no-match"
        browser.clear_filters()
        yield
        yield
        assert browser.selected_node() is None
        assert browser.results.get_visible_child_name() == "rows"
        assert "Host" in browser.visible_column_titles()
        assert [row.path for row in browser.visible_rows()] == ["/um", "/api/dois", "/img.png"]
        browser.search.set_text("~bs abacaxi")
        yield
        yield
        assert [row.path for row in browser.visible_rows()] == ["/api/dois"]
        browser.search.set_text("~naoexiste")
        yield
        assert browser.search.has_css_class("error")
        browser.search.set_text("image/png")
        yield
        yield
        assert [row.path for row in browser.visible_rows()] == ["/img.png"]
        assert not browser.search.has_css_class("error")
        # A barra de origens acompanha a busca: só sobra o host que tem a imagem.
        shown = [browser.tree_model.get_row(i) for i in range(browser.tree_model.get_n_items())]
        assert [row.get_item().name for row in shown if row] == [b]  # type: ignore[union-attr]

        image = next(i for i, item in browser.items.items() if item.row.path == "/img.png")
        browser.select(image)
        yield
        assert detail.pretty_stack.get_visible_child_name() == "image"
        detail.select_view("hex dump")
        yield
        assert detail.pretty_stack.get_visible_child_name() == "text"
        assert "89 50 4e 47" in _text(detail.pretty)
        detail.view_dropdown.set_selected(0)
        browser.search.set_text("")
        yield
        yield

        win._save_notes("investigar")
        yield
        assert browser.items[image].notes == "investigar"

        win.apply_settings(
            replace(
                win.settings,
                view=View(
                    focused=(Location(host="127.0.0.1", port=a.rsplit(":", 1)[1]),),
                    highlights=(Highlight(Location(path="/api/*"), color="verde"),),
                ),
            )
        )
        yield
        yield
        assert list(browser.items[api].css_classes) == ["gt-mark-verde"]
        assert [node.name for node in browser._root.child_nodes()] == [a, "Outros hosts"]
        browser.only_focused.set_active(True)
        yield
        yield
        assert [row.path for row in browser.visible_rows()] == ["/um", "/api/dois"]
        browser.only_focused.set_active(False)
        yield

        browser.selection.select_item(0, True)
        browser.selection.select_item(1, False)
        yield
        compare = win.lookup_action("compare")
        assert compare is not None and compare.get_enabled()
        win.actions.compare()
        yield
        _close_dialog(win)
        yield
        win.actions.clear_others()
        yield
        assert len(browser.items) == 2
        win.actions.remove_selected()
        yield
        assert len(browser.items) == 0 and browser._root.child_nodes() == []

    _drive(steps, tmp_path)


def test_editing_breakpoints_and_tools(tmp_path: Path) -> None:
    origin = _serve()

    def steps(win: Window) -> Iterator[None]:
        browser, detail = win.browser, win.detail
        assert browser.pages.get_visible_child_name() == "empty"
        _get(f"{origin}/api/x?id=1&debug=0")
        yield
        yield
        first = next(iter(browser.items))
        browser.select(first)
        yield

        # Tabelas editam partes do texto bruto.
        editor = detail.request
        editor.stack.set_visible_child_name("query")
        yield
        assert editor._tables["query"].pairs() == [("id", "1"), ("debug", "0")]
        editor._write_part("query", [("id", "2")])
        assert f"GET {origin}/api/x?id=2 HTTP/1.1" in editor.text()
        editor._write_part("cookies", [("sessao", "roubada")])
        assert "Cookie: sessao=roubada" in editor.text()
        editor.stack.set_visible_child_name("headers")
        yield
        assert ("Cookie", "sessao=roubada") in editor._tables["headers"].pairs()
        detail.response._format_json()
        assert '{\n  "ok": true\n}' in detail.response.text()

        win.replay()
        yield
        yield
        assert _Origin.seen[-1] == "/api/x?id=2"

        # Breakpoint por localização, criado a partir da requisição.
        win.actions.toggle_rule("break-here")
        yield
        assert len(win.settings.breakpoints.items) == 1
        marked = win.lookup_action("break-here")
        state = marked.get_state() if marked else None
        assert state is not None and state.get_boolean()  # o menu marca a regra
        assert '"breakpoints"' in (tmp_path / "config.json").read_text()
        seen = len(_Origin.seen)
        _get(f"{origin}/api/x?id=9")
        yield
        yield
        paused = browser.current()
        assert paused and paused.intercepted and win.resume_button.get_sensitive()
        assert detail.stack.get_visible_child_name() == "contents"
        assert detail.focused_side == "request"
        assert len(_Origin.seen) == seen
        detail.request.buffer.set_text(detail.request.text().replace("id=9", "id=editado"))
        win._resume()
        yield
        yield
        assert _Origin.seen[-1] == "/api/x?id=editado"
        assert detail.focused_side == "response"  # pausou também na resposta
        win._resume()
        yield

        breakpoints_toggle = next(b for b, _ in win.toggles if b.get_label() == "Breakpoints")
        breakpoints_toggle.set_active(False)
        yield
        assert not win.settings.breakpoints.enabled
        statuses.clear()
        _get(f"{origin}/api/x?id=livre")
        yield
        yield
        assert statuses == [200]

        win.actions.toggle_rule("block-host")
        yield
        statuses.clear()
        _get(f"{origin}/bloqueada")
        yield
        yield
        assert statuses == [403]

        for opener in (
            win._open_settings,
            win._open_compose,
            win.actions.open_repeat,
            win._open_error_log,
            win.actions.map_remote_here,
        ):
            opener()
            yield
            _close_dialog(win)
            yield

        total = len(browser.items)
        saved = win.engine.save_session(tmp_path / "sessao.har")
        win.clear()
        yield
        assert len(browser.items) == 0
        assert win.engine.load_session(tmp_path / "sessao.har") == saved == total
        yield
        yield
        assert len(browser.items) == total

        detail.stack.set_visible_child_name("chart")
        browser.select(next(iter(browser.items)))
        yield
        assert len(detail.chart._rows) == total

        auto = AutoSave(enabled=True, directory=str(tmp_path / "auto"), clear_after_saving=True)
        assert win.apply_settings(replace(win.settings, auto_save=auto)) is None
        assert win.auto_save_timer != 0
        win._auto_save()
        yield
        assert len(list((tmp_path / "auto").glob("shunt-*.har"))) == 1
        assert len(browser.items) == 0

    _drive(steps, tmp_path)


def test_sessions_columns_and_dialogs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(window_module, "PROFILES_DIRECTORY", tmp_path / "perfis")
    origin = _serve()

    def paths_in(win: Window, session: int) -> list[str]:
        return sorted(item.row.path for item in win.sessions[session].items.values())

    def steps(win: Window) -> Iterator[None]:
        first = win.current_session()
        _get(f"{origin}/um")
        yield
        yield
        second = win.new_session("Outra")
        win._show_session(second)
        yield
        assert win.current_session() == second and win.engine.active_session == second
        _get(f"{origin}/dois")
        yield
        yield
        assert (paths_in(win, first), paths_in(win, second)) == (["/um"], ["/dois"])

        # Copiar de uma sessão e colar na outra.
        win._show_session(first)
        yield
        win.browser.selection.select_item(0, True)
        yield
        win.actions.copy_flows()
        win._show_session(second)
        yield
        win.actions.paste_flows()
        yield
        yield
        assert paths_in(win, second) == ["/dois", "/um"]

        win.clear()  # limpa só a sessão aberta
        yield
        assert (paths_in(win, first), paths_in(win, second)) == (["/um"], [])

        win.tabs.close_page(win.tabs.get_page(win.sessions[second]))
        yield
        assert list(win.sessions) == [first] and win.engine.active_session == first

        view = replace(win.settings.view, header_columns=("Host",), hidden_columns=("Notas",))
        assert win.apply_settings(replace(win.settings, view=view)) is None
        yield
        yield
        titles = win.browser.visible_column_titles()
        assert titles[-1] == "Host" and "Notas" not in titles and "Caminho" in titles
        assert list(next(iter(win.browser.items.values())).extra) == [
            origin.removeprefix("http://")
        ]

        win.browser.select(next(iter(win.browser.items)))
        yield
        win.actions.reveal()
        yield
        revealed = win.browser.selected_node()
        assert revealed is not None and revealed.name == origin
        assert win.browser.current() is not None

        for opener in (win._open_profiles, win._open_connections, win._open_shortcuts):
            opener()
            yield
            _close_dialog(win)
            yield

        # Origens em ordem de chegada e, com a ordenação ligada, de A a Z.
        for name in ("zebra", "abelha"):
            _get(f"{origin}/{name}/item")
            yield
        yield
        host = win.browser._root.folders[origin]
        position = win.browser._tree_position(host)
        assert position is not None
        tree_row = win.browser.tree_model.get_row(position)
        assert tree_row is not None
        tree_row.set_expanded(True)
        yield

        def folder_order() -> list[str]:
            rows = (win.browser.tree_model.get_row(i) for i in range(len(host.folders) + 1))
            shown = [row.get_item() for row in rows if row is not None]
            return [node.name for node in shown if node is not host]  # type: ignore[union-attr]

        assert folder_order() == ["zebra", "abelha"]  # só pastas: as requisições ficam na lista
        win.browser.sort_by_name.set_active(True)
        yield
        assert folder_order() == ["abelha", "zebra"]

        # Outra máquina barrada: a faixa oferece liberar o endereço.
        win._on_client_refused("192.168.0.7")
        assert win.access_banner.get_revealed()
        win._allow_refused_client()
        yield
        assert win.settings.proxy.allowed_clients == ("192.168.0.7",)
        assert not win.access_banner.get_revealed()

        win.refresh_detail()
        win.detail.chart.export_png(tmp_path / "grafico.png")
        assert (tmp_path / "grafico.png").read_bytes().startswith(b"\x89PNG")

    _drive(steps, tmp_path)


def test_opens_a_session_file_given_at_startup(tmp_path: Path) -> None:
    origin = _serve()
    saved = tmp_path / "salva.har"

    def record(win: Window) -> Iterator[None]:
        _get(f"{origin}/gravada")
        yield
        yield
        assert win.engine.save_session(saved) == 1

    _drive(record, tmp_path)

    def reopened(win: Window) -> Iterator[None]:
        yield
        yield
        assert win.tabs.get_n_pages() == 2 and win.settings.throttle.enabled
        assert [item.row.path for item in win.browser.items.values()] == ["/gravada"]
        assert not window_module.settings_store.load(window_module.CONFIG_PATH).throttle.enabled

    _drive(reopened, tmp_path, session_file=saved, start_throttling=True)


def test_rearranges_at_medium_and_narrow_widths(tmp_path: Path) -> None:
    origin = _serve()

    def steps(win: Window) -> Iterator[None]:
        browser = win.browser
        _get(f"{origin}/um")
        yield
        browser.select(next(iter(browser.items)))
        yield
        # Média: as origens recolhem, a coluna Tipo sai e a bancada empilha.
        win._set_layout(True, False)
        assert browser.split.get_collapsed()
        assert "Tipo" not in browser.visible_column_titles()
        assert win.detail.bench.get_orientation() == Gtk.Orientation.VERTICAL
        assert win.left.get_visible() and win.right.get_visible()
        # Estreita: lista e detalhe são páginas; Enter abre o detalhe, "‹ Requisições" volta.
        win._set_layout(True, True)
        assert win.left.get_visible() and not win.right.get_visible()
        browser.list.emit("activate", 0)
        assert win.right.get_visible() and not win.left.get_visible()
        assert win.back_button.get_visible()
        win.back_button.emit("clicked")
        assert win.left.get_visible() and not win.right.get_visible()
        win._set_layout(False, False)
        assert "Tipo" in browser.visible_column_titles() and win.right.get_visible()
        yield

    _drive(steps, tmp_path)


class DescribeEmptySessionOwl:
    def test_is_awake_while_recording_and_asleep_while_paused(self) -> None:
        empty = window_module.EmptyState(
            "127.0.0.1:8888", lambda: None, lambda: None, lambda: None, False
        )
        try:
            assert empty.owl.mood == "idle"
            empty.set_recording(False)
            assert empty.owl.mood == "nap"
            empty.set_recording(True)
            assert empty.owl.mood == "idle"
            assert empty.page.get_paintable() is empty.owl
        finally:
            empty.owl.stop()


class DescribeInstallRootCertificate:
    PEM = "-----BEGIN PRIVATE KEY-----\nk\n-----END PRIVATE KEY-----\n" + (
        "-----BEGIN CERTIFICATE-----\nc\n-----END CERTIFICATE-----\n"
    )

    def test_replaces_the_ca_and_drops_the_derived_files(self, tmp_path: Path) -> None:
        directory = tmp_path / "ca"
        directory.mkdir()
        (directory / "mitmproxy-ca-cert.pem").write_text("antigo")
        (directory / "outro.txt").write_text("fica")
        source = tmp_path / "time.pem"
        source.write_text(self.PEM)

        window_module.install_root_certificate(source, directory)

        installed = directory / "mitmproxy-ca.pem"
        assert installed.read_text() == self.PEM and installed.stat().st_mode & 0o777 == 0o600
        assert sorted(path.name for path in directory.iterdir()) == [
            "mitmproxy-ca.pem",
            "outro.txt",
        ]

    @pytest.mark.parametrize("content", ["", "-----BEGIN CERTIFICATE-----\nsó o certificado"])
    def test_refuses_a_file_without_key_and_certificate(self, tmp_path: Path, content: str) -> None:
        directory = tmp_path / "ca"
        directory.mkdir()
        (directory / "mitmproxy-ca.pem").write_text("atual")
        source = tmp_path / "ruim.pem"
        source.write_text(content)
        with pytest.raises(ValueError, match="chave privada"):
            window_module.install_root_certificate(source, directory)
        assert (directory / "mitmproxy-ca.pem").read_text() == "atual"


def test_moves_the_tabs_that_do_not_fit_a_narrow_card_into_its_menu(tmp_path: Path) -> None:
    origin = _serve()

    def steps(win: Window) -> Iterator[None]:
        win.set_default_size(1500, 850)
        _get(f"{origin}/um")
        yield
        win.browser.select(next(iter(win.browser.items)))
        win.detail.stack.set_visible_child_name("contents")
        yield
        # Side by side, a request card has room for Raw and Headers only: the rest go to "⋮".
        editor = win.detail.request
        assert [item.get_label() for item in editor.moved_tabs] == [
            "Query",
            "Cookies",
            tr("Formulário"),
        ]
        assert all(item.get_visible() for item in editor.moved_tabs)
        # Stacked, the card is wide enough for every tab, and the menu holds only the tools.
        win._set_layout(True, False)
        yield
        yield
        assert not any(item.get_visible() for item in editor.moved_tabs)

    _drive(steps, tmp_path)


def test_a_file_that_cannot_be_opened_leaves_no_empty_session(tmp_path: Path) -> None:
    broken = tmp_path / "quebrada.chlsj"
    broken.write_text("isto não é uma sessão")

    def steps(win: Window) -> Iterator[None]:
        win._load_session_file(broken)
        yield
        yield
        assert win.tabs.get_n_pages() == 1 and len(win.sessions) == 1

    _drive(steps, tmp_path)


def _post(url: str, body: bytes, content_type: str) -> None:
    def go() -> None:
        client = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=10)
        client.request("POST", url, body=body, headers={"Content-Type": content_type})
        client.getresponse().read()

    threading.Thread(target=go, daemon=True).start()


def _widgets(root: Gtk.Widget, kind: type[Gtk.Widget]) -> list[Gtk.Widget]:
    found, child = [], root.get_first_child()
    while child is not None:
        if isinstance(child, kind):
            found.append(child)
        found.extend(_widgets(child, kind))
        child = child.get_next_sibling()
    return found


def _confirm_dialog(win: Window) -> None:
    """Clica no botão principal (o "Aplicar"/"OK") do diálogo aberto."""
    dialog = win.get_visible_dialog()
    assert dialog is not None, "nenhum diálogo abriu"
    button = next(b for b in _widgets(dialog, Gtk.Button) if b.has_css_class("suggested-action"))
    button.emit("clicked")


def test_edits_a_protobuf_body_at_a_breakpoint(tmp_path: Path) -> None:
    file = descriptor_pb2.FileDescriptorProto(name="loja.proto", package="loja")
    message = file.message_type.add(name="Pedido")
    message.field.add(name="id", number=1, type=3, label=1)
    descriptor = tmp_path / "loja.desc"
    descriptor.write_bytes(descriptor_pb2.FileDescriptorSet(file=[file]).SerializeToString())
    origin = _serve()

    def steps(win: Window) -> Iterator[None]:
        settings = replace(win.settings, protobuf=Protobuf(descriptors=(str(descriptor),)))
        assert win.apply_settings(settings) is None
        win.breakpoint_entry.set_text("~q")
        win.breakpoint_entry.emit("activate")
        content_type = "application/x-protobuf; messageType=loja.Pedido"
        _post(f"{origin}/pedido", b"\x08\x2a", content_type)  # id=42
        yield
        yield
        assert win.browser.current() is not None and win.release_button.get_sensitive()

        win._edit_body(win.detail.request)
        yield
        dialog = win.get_visible_dialog()
        assert dialog is not None
        view = _widgets(dialog, Gtk.TextView)[0]
        assert isinstance(view, Gtk.TextView)
        assert view.get_buffer().props.text == "id: 42\n"
        view.get_buffer().set_text("id: 7")
        _confirm_dialog(win)
        yield
        assert win.detail.request.body_override == b"\x08\x07"
        assert "corpo binário editado: 2 bytes" in win.detail.request.text()
        win._resume()
        yield
        yield
        assert _Origin.posted == [b"\x08\x07"]

        # "Sem editar" libera a segunda requisição como veio, mesmo com edições no editor.
        _post(f"{origin}/pedido", b"\x08\x2a", content_type)
        yield
        yield
        win.detail.request.buffer.set_text("lixo que não deve ir")
        win.release_button.emit("clicked")
        yield
        yield
        assert _Origin.posted == [b"\x08\x07", b"\x08\x2a"]

    _drive(steps, tmp_path)


def test_edits_an_amf_body_at_a_breakpoint(tmp_path: Path) -> None:
    def packet(number: float) -> bytes:
        envelope = b"\x00\x00\x00\x00\x00\x01\x00\x04alvo\x00\x02/1\xff\xff\xff\xff"
        return envelope + b"\x00" + struct.pack(">d", number)

    origin = _serve()

    def steps(win: Window) -> Iterator[None]:
        win.breakpoint_entry.set_text("~q")
        win.breakpoint_entry.emit("activate")
        _post(f"{origin}/gateway", packet(42.0), "application/x-amf")
        yield
        yield
        win._edit_body(win.detail.request)
        yield
        dialog = win.get_visible_dialog()
        assert dialog is not None
        entries = [e for e in _widgets(dialog, Gtk.Entry) if isinstance(e, Gtk.Entry)]
        values = [entry for entry in entries if entry.get_text() == "42.0"]
        assert len(values) == 1
        values[0].set_text("7")
        _confirm_dialog(win)
        yield
        win._resume()
        yield
        yield
        assert _Origin.posted == [packet(7.0)]

    _drive(steps, tmp_path)


def _text_inside(widget: Gtk.Widget) -> str:
    texts = [
        w.get_label() or ""
        for w in [widget, *_widgets(widget, Gtk.Label)]
        if isinstance(w, Gtk.Label)
    ]
    return " ".join(text for text in texts if text)


def _has_name(button: Gtk.Widget) -> bool:
    """O leitor de tela tem o que dizer: texto, dica ou nome dado explicitamente."""
    parent = button.get_parent()
    owner = parent if isinstance(parent, Gtk.MenuButton) else button
    return bool(
        _text_inside(button)
        or owner.get_tooltip_text()
        or Gtk.test_accessible_has_property(owner, Gtk.AccessibleProperty.LABEL)
    )


def _press_menu_key(view: Gtk.Widget) -> bool:
    """Dispara o atalho Shift+F10 (ou Menu) instalado em `view`."""
    controllers = view.observe_controllers()
    for index in range(controllers.get_n_items()):
        keys = controllers.get_item(index)
        if not isinstance(keys, Gtk.ShortcutController):
            continue
        for position in range(keys.get_n_items()):
            shortcut = keys.get_item(position)
            trigger = shortcut.get_trigger() if isinstance(shortcut, Gtk.Shortcut) else None
            action = shortcut.get_action() if isinstance(shortcut, Gtk.Shortcut) else None
            if trigger and action and "F10" in trigger.to_string():
                return action.activate(Gtk.ShortcutActionFlags(0), view, None)
    return False


def test_works_with_the_keyboard_and_a_screen_reader(tmp_path: Path) -> None:
    """Sem mouse e sem ver a tela: todo botão tem nome, as listas têm nome e saem com Tab,
    o menu de contexto abre pelo teclado e as colunas crescem com o texto grande."""
    origin = _serve()

    def steps(win: Window) -> Iterator[None]:
        _get(f"{origin}/api/um")
        yield
        yield
        browser = win.browser
        buttons = [b for b in _widgets(win, Gtk.Button) if b.get_mapped()]
        assert buttons and [b for b in buttons if not _has_name(b)] == []
        assert Gtk.test_accessible_has_property(browser.search, Gtk.AccessibleProperty.LABEL)
        for view in (browser.list, browser.tree):
            assert Gtk.test_accessible_has_property(view, Gtk.AccessibleProperty.LABEL)
            assert view.get_tab_behavior() == Gtk.ListTabBehavior.ITEM

        browser.selection.select_item(0, True)
        yield
        assert _press_menu_key(browser.list)
        yield
        assert browser.flow_popover is not None and browser.flow_popover.get_visible()
        browser.flow_popover.popdown()

        method = browser.list.get_columns().get_item(0)
        settings = Gtk.Settings.get_default()
        assert isinstance(method, Gtk.ColumnViewColumn) and settings is not None
        before, dpi = method.get_fixed_width(), settings.props.gtk_xft_dpi
        settings.props.gtk_xft_dpi = int((dpi if dpi > 0 else 96 * 1024) * 1.5)
        yield
        try:
            assert method.get_fixed_width() > before  # "Texto grande" não corta o método
        finally:
            settings.props.gtk_xft_dpi = dpi

    _drive(steps, tmp_path)
