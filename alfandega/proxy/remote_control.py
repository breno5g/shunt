"""Interface web de controle, servida em http://control.alfandega/ através do proxy.

Equivale ao "Web Interface" do Charles: liga/desliga gravação e ferramentas, limpa e
exporta a sessão, encerra o programa. Serve para automação e para o modo sem janela.
"""

from __future__ import annotations

import base64
import hmac
import html
import json
from dataclasses import replace
from typing import Protocol
from urllib.parse import parse_qsl

from mitmproxy import http

from ..core.settings import Settings
from ..i18n import tr

CONTROL_HOST = "control.alfandega"
# Um site aberto no navegador não consegue mandar este cabeçalho para outro domínio
# sem autorização (CORS), então exigir ele impede que páginas da web acionem o controle.
ACTION_HEADER = "x-alfandega-control"
TOOLS = (
    "breakpoints",
    "map_remote",
    "map_local",
    "rewrite",
    "block_list",
    "allow_list",
    "no_caching",
    "block_cookies",
    "dns_spoofing",
    "mirror",
    "client_process",
    "throttle",
)
EXPORT_TYPES = {
    ".har": "application/json",
    ".csv": "text/csv",
    ".flows": "application/octet-stream",
}
_CONTROL_MARK = "alfandega_control"

# A página inteira é um texto só para traduzir: quem traduz mantém as marcas HTML.
_PAGE = tr("""<!doctype html><meta charset="utf-8"><title>Alfândega</title>
<style>body{{font:15px system-ui;max-width:40em;margin:2em auto}}button{{margin:.2em}}</style>
<h1>Alfândega</h1>
<p>Gravação: <b>{recording}</b>
<button onclick="act('/recording/start')">Gravar</button>
<button onclick="act('/recording/stop')">Pausar</button>
<button onclick="act('/session/clear')">Limpar sessão</button></p>
<h2>Ferramentas</h2>{tools}
<h2>Sessão</h2>
<p><a href="/session/export.har">HAR</a> · <a href="/session/export.csv">CSV</a> ·
<a href="/session/export.flows">mitmproxy</a></p>
<p><button onclick="if(confirm('Encerrar o Alfândega?'))act('/quit')">Encerrar</button></p>
<script>function act(path){{fetch(path,{{method:'POST',headers:{{'{header}':'1'}}}})
.then(()=>location.reload())}}</script>""")


class Controller(Protocol):
    """O que a interface web pode fazer; implementado pelo motor."""

    def settings(self) -> Settings: ...
    def change_settings(self, settings: Settings) -> None: ...
    def recording(self) -> bool: ...
    def set_recording(self, on: bool) -> None: ...
    def clear_session(self) -> None: ...
    def export_session(self, suffix: str) -> bytes: ...
    def request_quit(self) -> None: ...


def is_control(flow: http.HTTPFlow) -> bool:
    """A requisição era para a interface web (não deve ser gravada nem alterada)."""
    return bool(flow.metadata.get(_CONTROL_MARK))


def _reply(status: int, body: str | bytes, content_type: str = "text/plain") -> http.Response:
    charset = "" if isinstance(body, bytes) else "; charset=utf-8"
    return http.Response.make(status, body, {"content-type": f"{content_type}{charset}"})


class RemoteControl:
    """Addon do mitmproxy que responde às requisições para CONTROL_HOST."""

    def __init__(self, controller: Controller) -> None:
        self._controller = controller

    def request(self, flow: http.HTTPFlow) -> None:
        if flow.request.pretty_host != CONTROL_HOST:
            return
        flow.metadata[_CONTROL_MARK] = True
        flow.response = self._respond(flow.request)

    def _respond(self, request: http.Request) -> http.Response:
        config = self._controller.settings().remote_control
        if not config.enabled:
            return _reply(
                403, tr("A interface web está desligada (Configurações › Controle remoto).")
            )
        if config.username and not self._authorized(request, config.username, config.password):
            denied = _reply(401, tr("Usuário e senha necessários."))
            denied.headers["www-authenticate"] = 'Basic realm="Alfândega"'
            return denied
        path, _, query = request.path.partition("?")
        if request.method == "GET":
            return self._read(path)
        if request.method != "POST" or ACTION_HEADER not in request.headers:
            return _reply(
                403,
                tr("Ações exigem POST com o cabeçalho {ACTION_HEADER}.").format(
                    ACTION_HEADER=ACTION_HEADER
                ),
            )
        try:
            return self._act(path, dict(parse_qsl(query)))
        except ValueError as error:
            return _reply(400, str(error))

    @staticmethod
    def _authorized(request: http.Request, username: str, password: str) -> bool:
        expected = base64.b64encode(f"{username}:{password}".encode()).decode()
        given = request.headers.get("authorization", "").removeprefix("Basic ").strip()
        return hmac.compare_digest(given.encode(), expected.encode())

    def _tool_states(self) -> dict[str, bool]:
        settings = self._controller.settings()
        return {name.replace("_", "-"): getattr(settings, name).enabled for name in TOOLS}

    def _read(self, path: str) -> http.Response:
        if path == "/":
            return _reply(200, self._page(), "text/html")
        if path == "/status":
            status = {"recording": self._controller.recording(), "tools": self._tool_states()}
            return _reply(200, json.dumps(status), "application/json")
        suffix = path.removeprefix("/session/export")
        if path.startswith("/session/export") and suffix in EXPORT_TYPES:
            exported = _reply(200, self._controller.export_session(suffix), EXPORT_TYPES[suffix])
            exported.headers["content-disposition"] = f'attachment; filename="sessao{suffix}"'
            return exported
        return _reply(404, tr("Não existe."))

    def _act(self, path: str, query: dict[str, str]) -> http.Response:
        controller = self._controller
        match path.strip("/").split("/"):
            case ["recording", "start" | "stop" as verb]:
                controller.set_recording(verb == "start")
            case ["throttling", "activate" | "deactivate" as verb]:
                self._set_throttling(verb == "activate", query.get("preset"))
            case ["tools", name, "enable" | "disable" as verb]:
                self._set_tool(name.replace("-", "_"), verb == "enable")
            case ["session", "clear"]:
                controller.clear_session()
            case ["quit"]:
                controller.request_quit()
            case _:
                return _reply(404, tr("Ação desconhecida."))
        return _reply(200, "ok")

    def _set_throttling(self, on: bool, preset: str | None) -> None:
        """Liga/desliga o Throttle; `?preset=` também troca o perfil de rede."""
        settings = self._controller.settings()
        if preset is not None and preset not in settings.throttle.preset_names():
            known = ", ".join(settings.throttle.preset_names())
            raise ValueError(
                tr("Perfil de rede desconhecido: {preset}. Existem: {known}").format(
                    preset=preset, known=known
                )
            )
        throttle = replace(settings.throttle, enabled=on, preset=preset or settings.throttle.preset)
        self._controller.change_settings(replace(settings, throttle=throttle))

    def _set_tool(self, name: str, on: bool) -> None:
        if name not in TOOLS:
            raise ValueError(tr("Ferramenta desconhecida: {name}").format(name=name))
        settings = self._controller.settings()
        changed = replace(settings, **{name: replace(getattr(settings, name), enabled=on)})
        self._controller.change_settings(changed)

    def _page(self) -> str:
        tools = "".join(
            f"<p>{html.escape(name)}: <b>{tr('ligada') if on else tr('desligada')}</b>"
            f"""<button onclick="act('/tools/{name}/enable')">{tr("Ligar")}</button>"""
            f"""<button onclick="act('/tools/{name}/disable')">{tr("Desligar")}</button></p>"""
            for name, on in self._tool_states().items()
        )
        recording = tr("ligada") if self._controller.recording() else tr("pausada")
        return _PAGE.format(recording=recording, tools=tools, header=ACTION_HEADER)
