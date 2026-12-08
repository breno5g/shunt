"""Motor do proxy: mitmproxy rodando numa thread própria.

Todo acesso a flows acontece na thread do mitmproxy (via Engine._call);
quem usa o motor só recebe FlowRow e FlowDetail, que são imutáveis, e os
erros de entrada do usuário chegam sempre como ValueError.
"""

from __future__ import annotations

import asyncio
import difflib
import logging
import tempfile
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Literal

from mitmproxy import (
    connection,
    contentviews,
    exceptions,
    flowfilter,
    http,
    io,
    options,
    tls,
)
from mitmproxy.addons import export
from mitmproxy.flow import Flow
from mitmproxy.net.http import url as url_parser
from mitmproxy.proxy.server import ConnectionHandler
from mitmproxy.tools.dump import DumpMaster

from ..core.location import Target, any_matches, wildcard_matches
from ..core.settings import Settings
from ..i18n import tr
from ..observability import monitored
from . import charles_export, charles_io, pcap_io, protobuf_view
from .message import (
    MAX_EDITABLE_BYTES,
    apply_request_text,
    apply_response_text,
    request_to_text,
    response_to_text,
)
from .options import mitmproxy_options
from .remote_control import RemoteControl, is_control
from .rewrite import Phase, target_of
from .tools import Tools

log = logging.getLogger(__name__)

Side = Literal["request", "response"]
STARTUP_TIMEOUT_SECONDS = 5


@dataclass(frozen=True)
class FlowRow:
    id: str
    method: str
    host: str
    """Esquema, host e porta fora do padrão: "https://exemplo.com:8443"."""
    path: str
    status: str
    content_type: str
    size: int
    started: float
    duration_ms: int | None
    intercepted: bool
    matches: bool
    """Passa no filtro de visão do motor (sempre True sem filtro)."""
    focused: bool
    color: str
    notes: str
    session: int
    extra: tuple[str, ...]
    """Valor dos cabeçalhos pedidos em View.header_columns, na mesma ordem."""
    breakpoint: bool = False
    """Um breakpoint ligado (por localização ou pelo filtro) pausaria esta requisição."""


TimingPhase = tuple[str, int, int]
"""Uma fase do tempo de uma requisição: chave, início e fim em ms desde a chegada dela."""


def timeline(flow: http.HTTPFlow) -> tuple[TimingPhase, ...]:
    """As fases de uma requisição, em ordem: "send" (o proxy recebe a requisição), "connect" e
    "tls" (só se a conexão com o servidor foi aberta para ela, e não reaproveitada), "wait" (até
    o começo da resposta) e "receive". As que não aconteceram ficam de fora.
    """
    request, response, server = flow.request, flow.response, flow.server_conn
    origin = request.timestamp_start
    spans: list[tuple[str, float | None, float | None]] = [("send", origin, request.timestamp_end)]
    ready = [request.timestamp_end]
    if server.timestamp_start is not None and server.timestamp_start >= origin:
        spans += [
            ("connect", server.timestamp_start, server.timestamp_tcp_setup),
            ("tls", server.timestamp_tcp_setup, server.timestamp_tls_setup),
        ]
        ready += [server.timestamp_tcp_setup, server.timestamp_tls_setup]
    if response is not None:
        waited_from = max((moment for moment in ready if moment is not None), default=None)
        spans += [
            ("wait", waited_from, response.timestamp_start),
            ("receive", response.timestamp_start, response.timestamp_end),
        ]
    return tuple(
        (key, round((start - origin) * 1000), round((end - origin) * 1000))
        for key, start, end in spans
        if start is not None and end is not None and end >= start
    )


@dataclass(frozen=True)
class FlowDetail:
    request: str
    response: str
    pretty: str
    overview: str
    websocket: str
    notes: str
    image: bytes
    """Corpo da resposta quando ela é uma imagem; vazio caso contrário."""
    amf: bytes
    """Corpo da mensagem escolhida em `pretty_of` quando é AMF; vazio caso contrário."""
    timing: tuple[TimingPhase, ...] = ()
    """As fases do tempo, para a régua da Visão geral (ver `timeline`)."""


def view_names() -> list[str]:
    """Formatos disponíveis para a visualização do corpo."""
    return [*contentviews.registry.available_views(), protobuf_view.VIEW_NAME]


def _ms(start: float | None, end: float | None) -> str:
    return "—" if start is None or end is None else f"{max(0, round((end - start) * 1000))} ms"


def _address(address: tuple[str, int] | None) -> str:
    return f"{address[0]}:{address[1]}" if address else "—"


def _size(message: http.Message) -> str:
    wire = len(message.raw_content or b"")
    decoded = len(message.get_content(strict=False) or b"")
    return f"{wire} B" if decoded == wire else f"{wire} B ({decoded} B descomprimido)"


def _overview(flow: http.HTTPFlow) -> str:
    request, response = flow.request, flow.response
    client, server = flow.client_conn, flow.server_conn
    lines = [
        ("URL", request.pretty_url),
        (tr("Método"), request.method),
        # Só o código e a frase: a explicação já está no título do detalhe, logo acima.
        (tr("Status"), f"{response.status_code} {response.reason}" if response else "—"),
        (tr("Protocolo"), request.http_version),
        (tr("Tipo"), response.headers.get("content-type", "—") if response else "—"),
        (tr("Cliente"), _address(client.peername)),
        (tr("Servidor"), _address(server.peername or server.address)),
    ]
    if server.tls_version:
        lines.append(
            (
                "TLS",
                f"{server.tls_version} · {server.cipher or '—'} · "
                f"SNI {server.sni or '—'} · ALPN {(server.alpn or b'').decode() or '—'}",
            )
        )
    lines += [
        (tr("Tamanho req."), _size(request)),
        (tr("Tamanho resp."), _size(response) if response else "—"),
        # As fases do tempo vão para a régua (FlowDetail.timing); aqui só o total.
        (tr("Total"), _ms(request.timestamp_start, response.timestamp_end if response else None)),
    ]
    if flow.is_replay:
        lines.append((tr("Origem"), tr("reenviado pelo Shunt")))
    if flow.error:
        lines.append((tr("Erro"), flow.error.msg))
    return "\n".join(f"{label:<15}{value}" for label, value in lines)


def _websocket(flow: http.HTTPFlow) -> str:
    if not flow.websocket:
        return ""
    lines = []
    for message in flow.websocket.messages:
        arrow = "→ enviado " if message.from_client else "← recebido"
        time = datetime.fromtimestamp(message.timestamp).strftime("%H:%M:%S.%f")[:-3]
        body = (
            message.text
            if message.is_text
            else tr("<{len} bytes binários>").format(len=len(message.content))
        )
        lines.append(f"{arrow}  {time}\n{body}\n")
    return "\n".join(lines)


def _exchange_text(flow: http.HTTPFlow) -> list[str]:
    response = response_to_text(flow.response) if flow.response else ""
    return f"{request_to_text(flow.request)}\n\n{response}".splitlines()


class _Tap:
    """Addon do mitmproxy: pausa nos breakpoints e avisa o motor."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def request(self, flow: http.HTTPFlow) -> None:
        if not is_control(flow):
            self._engine._pause_if_matched(flow, "request")
            self._engine._emit(flow)

    def response(self, flow: http.HTTPFlow) -> None:
        if not is_control(flow):
            self._engine._pause_if_matched(flow, "response")
            self._engine._emit(flow)

    def error(self, flow: http.HTTPFlow) -> None:
        if not is_control(flow):
            self._engine._emit(flow)

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        limit = self._engine._tools.settings.recording.max_websocket_messages
        messages = flow.websocket.messages if flow.websocket else []
        if limit > 0 and len(messages) > limit:
            del messages[: len(messages) - limit]  # as mais antigas saem primeiro
        self._engine._emit(flow)

    def tls_failed_client(self, data: tls.TlsData) -> None:
        # Sem handshake não existe flow: avisa à parte, senão a lista só fica vazia.
        self._engine._on_tls_failed(data.conn.sni or "o cliente")


class _Control:
    """O que a interface web pode pedir ao motor (já roda na thread do mitmproxy)."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def settings(self) -> Settings:
        return self._engine._tools.settings

    def change_settings(self, settings: Settings) -> None:
        self._engine._apply(settings)
        self._engine._on_settings_changed(settings)

    def recording(self) -> bool:
        return self._engine.recording

    def set_recording(self, on: bool) -> None:
        self._engine.recording = on
        self._engine._on_recording_changed(on)

    def clear_session(self) -> None:
        self._engine._clear(self._engine.active_session)

    def export_session(self, suffix: str) -> bytes:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / f"sessao{suffix}"
            self._engine._write_session(path, self._engine._session_flows(None))
            return path.read_bytes()

    def request_quit(self) -> None:
        self._engine._on_quit()


class Engine:
    def __init__(
        self,
        on_row: Callable[[FlowRow], object],
        host: str = "127.0.0.1",
        port: int = 8888,
        on_tls_failed: Callable[[str], object] = lambda host: None,
        on_removed: Callable[[set[str]], object] = lambda ids: None,
        on_settings_changed: Callable[[Settings], object] = lambda settings: None,
        on_recording_changed: Callable[[bool], object] = lambda on: None,
        on_quit: Callable[[], object] = lambda: None,
        on_client_refused: Callable[[str], object] = lambda address: None,
    ) -> None:
        """Os callbacks rodam na thread do mitmproxy.

        `on_row` a cada mudança de um flow; `on_tls_failed` (com o host) quando o
        cliente recusa o handshake TLS; `on_removed` quando flows deixam a sessão
        (limpar, remover ou limite de gravação). Quem consome deve aplicar as
        remoções na mesma ordem em que chegam em relação a `on_row`: uma linha
        emitida antes de um "limpar" não pode ressuscitar o flow depois dele.
        `on_settings_changed`, `on_recording_changed` e `on_quit` vêm da interface
        web de controle; `on_client_refused` recebe o IP barrado pelo controle de acesso.

        Cada flow pertence a uma sessão (um inteiro escolhido por quem usa o motor);
        os novos entram em `active_session`.
        """
        self.recording = True
        self.active_session = 1
        self._on_row = on_row
        self._on_tls_failed = on_tls_failed
        self._on_removed = on_removed
        self._on_settings_changed = on_settings_changed
        self._on_recording_changed = on_recording_changed
        self._on_quit = on_quit
        self._session_of: dict[str, int] = {}
        self._host = host
        self._port = port
        self._flows: dict[str, http.HTTPFlow] = {}
        # Flows removidos enquanto ainda estavam em andamento: não voltam ao terminar.
        self._forgotten: set[str] = set()
        self._breakpoint: flowfilter.TFilter | None = None
        self._view_filter: flowfilter.TFilter | None = None
        self._tools = Tools(on_client_refused)
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, name="mitmproxy", daemon=True)

    # --- ciclo de vida ------------------------------------------------------

    def start(self) -> None:
        """Sobe o proxy. Levanta RuntimeError se a porta não abrir (ex.: já em uso)."""
        self._thread.start()
        if not self._ready.wait(timeout=10):
            raise RuntimeError(tr("O motor do proxy não iniciou; veja o log."))
        deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
        while self.listen_port() is None:
            if time.monotonic() > deadline:
                self.stop()
                raise RuntimeError(
                    tr(
                        "Não consegui abrir a porta {port} em {host}. Ela já está em uso por "
                        "outro programa (o Charles usa a 8888)?"
                    ).format(port=self._port, host=self._host)
                )
            time.sleep(0.05)

    def stop(self) -> None:
        self._call(self._master.shutdown)
        self._thread.join(timeout=5)

    def listen_port(self) -> int | None:
        """Porta realmente aberta, ou None se o proxy (ainda) não está ouvindo."""

        def read() -> int | None:
            server = self._master.addons.get("proxyserver")
            addresses = server.listen_addrs() if server else []
            return addresses[0][1] if addresses else None

        return self._call(read)

    # --- configuração -------------------------------------------------------

    @monitored("motor.apply_settings")
    def apply_settings(self, settings: Settings) -> None:
        """Levanta ValueError se algo for inválido, sem deixar efeito parcial."""
        self._call(lambda: self._apply(settings))

    def _apply(self, settings: Settings) -> None:
        previous = self._tools.settings
        self._tools.apply(settings)
        try:
            self._master.options.update(
                **mitmproxy_options(settings, self._tools.server_certificates, self._tools.routing)
            )
        except exceptions.OptionsError as error:
            self._tools.apply(previous)
            raise ValueError(str(error)) from error
        for flow in self._flows.values():  # foco, destaque e colunas podem ter mudado
            self._emit(flow)

    def set_breakpoint(self, expression: str) -> None:
        """Filtro do mitmproxy; vazio desliga. Levanta ValueError se inválido.

        Reemite as linhas, que mostram quais requisições ele pausaria.
        """
        parsed = flowfilter.parse(expression) if expression.strip() else None

        def go() -> None:
            self._breakpoint = parsed
            for flow in self._flows.values():
                self._emit(flow)

        self._call(go)

    @monitored("motor.set_view_filter")
    def set_view_filter(self, expression: str) -> None:
        """Filtro do mitmproxy para FlowRow.matches (ex.: ~b texto); vazio desliga.

        Levanta ValueError se inválido. Reemite todas as linhas.
        """
        parsed = flowfilter.parse(expression) if expression.strip() else None

        def go() -> None:
            self._view_filter = parsed
            for flow in self._flows.values():
                self._emit(flow)

        self._call(go)

    # --- leitura ------------------------------------------------------------

    @monitored("motor.detail")
    def detail(self, flow_id: str, view: str = "auto", pretty_of: Side = "response") -> FlowDetail:
        def read() -> FlowDetail:
            flow = self._flows[flow_id]
            response = flow.response
            message = response if pretty_of == "response" and response else flow.request
            chosen = self._mapped_view(message) if view == "auto" else view
            if chosen == protobuf_view.VIEW_NAME:
                pretty_text = self._protobuf_text(flow, message)
            else:
                pretty_text = contentviews.prettify_message(message, flow, chosen).text
            is_image = bool(
                response and response.headers.get("content-type", "").startswith("image/")
            )
            return FlowDetail(
                request=request_to_text(flow.request),
                response=response_to_text(response) if response else "",
                pretty=pretty_text[:MAX_EDITABLE_BYTES],
                overview=_overview(flow),
                websocket=_websocket(flow),
                notes=flow.comment,
                image=(response.get_content(strict=False) or b"") if response and is_image else b"",
                amf=(message.get_content(strict=False) or b"")
                if "application/x-amf" in message.headers.get("content-type", "")
                else b"",
                timing=timeline(flow),
            )

        return self._call(read)

    def _mapped_view(self, message: http.Message) -> str:
        """O formato configurado para o tipo de conteúdo da mensagem, ou "auto"."""
        content_type = message.headers.get("content-type", "").partition(";")[0].strip()
        known = view_names()
        return next(
            (
                mapping.view
                for mapping in self._tools.settings.view.viewer_mappings
                if wildcard_matches(mapping.content_type.strip(), content_type)
                and mapping.content_type.strip()
                and mapping.view in known
            ),
            "auto",
        )

    def _protobuf_type(self, flow: http.HTTPFlow, message: http.Message) -> tuple[str, bool]:
        """(tipo da mensagem, se é lista delimitada): do Content-Type ou do mapeamento."""
        config = self._tools.settings.protobuf
        parameters = protobuf_view.content_type_parameters(message.headers.get("content-type", ""))
        target = target_of(flow.request)
        mapping = next((m for m in config.mappings if m.location.matches(target)), None)
        message_type = parameters.get("messagetype") or (mapping.message_type if mapping else "")
        delimited = parameters.get("delimited") == "true" or bool(mapping and mapping.delimited)
        return message_type, delimited

    def _protobuf_text(self, flow: http.HTTPFlow, message: http.Message) -> str:
        """Decodifica com os descritores; o motivo de não conseguir vira o próprio texto."""
        try:
            return protobuf_view.render(
                message.get_content(strict=False) or b"",
                self._tools.settings.protobuf.descriptors,
                *self._protobuf_type(flow, message),
            )
        except ValueError as error:
            return str(error)

    def protobuf_text(self, flow_id: str, side: Side, body: bytes | None = None) -> str:
        """O corpo (ou `body`, uma versão já editada) como texto Protobuf, para editar.

        Levanta ValueError se não der para decodificar.
        """

        def read() -> str:
            flow = self._flows[flow_id]
            message = flow.response if side == "response" and flow.response else flow.request
            return protobuf_view.render(
                message.get_content(strict=False) or b"" if body is None else body,
                self._tools.settings.protobuf.descriptors,
                *self._protobuf_type(flow, message),
            )

        return self._call(read)

    def protobuf_encode(self, flow_id: str, side: Side, text: str) -> bytes:
        """Texto Protobuf editado → corpo binário do tipo daquele flow. ValueError se inválido."""

        def encode() -> bytes:
            flow = self._flows[flow_id]
            message = flow.response if side == "response" and flow.response else flow.request
            return protobuf_view.encode(
                text,
                self._tools.settings.protobuf.descriptors,
                *self._protobuf_type(flow, message),
            )

        return self._call(encode)

    def curl(self, flow_id: str) -> str:
        return self._call(lambda: export.curl_command(self._flows[flow_id]))

    def body(self, flow_id: str, side: Side) -> bytes:
        """Corpo decodificado (sem gzip etc.). Vazio se não houver."""

        def read() -> bytes:
            flow = self._flows[flow_id]
            message = flow.response if side == "response" else flow.request
            return (message.get_content(strict=False) if message else None) or b""

        return self._call(read)

    def diff(self, first_id: str, second_id: str) -> str:
        """Diferença (formato unificado) entre duas trocas requisição/resposta."""

        def read() -> str:
            first, second = self._flows[first_id], self._flows[second_id]
            lines = difflib.unified_diff(
                _exchange_text(first),
                _exchange_text(second),
                first.request.pretty_url,
                second.request.pretty_url,
                lineterm="",
            )
            return "\n".join(lines) or tr("As duas trocas são idênticas.")

        return self._call(read)

    # --- ações sobre flows --------------------------------------------------

    @monitored("motor.resume")
    def resume(
        self, flow_id: str, request_text: str, response_text: str, body: bytes | None = None
    ) -> None:
        """Aplica a edição da fase pausada e libera o flow. ValueError se inválida.

        `body` substitui o corpo daquela fase (corpos binários editados como AMF/Protobuf).
        """

        def go() -> None:
            flow = self._flows[flow_id]
            message: http.Message = flow.response or flow.request
            if flow.response:
                apply_response_text(flow.response, response_text)
            else:
                apply_request_text(flow.request, request_text)
            if body is not None:
                message.content = body
            flow.resume()
            self._emit(flow)

        self._call(go)

    def resume_unchanged(self, flow_id: str) -> None:
        """Libera o flow pausado sem nenhuma edição (o "Cancel" do Charles)."""

        def go() -> None:
            flow = self._flows[flow_id]
            flow.resume()
            self._emit(flow)

        self._call(go)

    @monitored("motor.kill")
    def kill(self, flow_id: str) -> None:
        def go() -> None:
            flow = self._flows[flow_id]
            # kill() sozinho não acorda quem espera o flow pausado e o cliente
            # fica pendurado; resume() acorda, e o erro já está marcado quando
            # o proxy retoma (tudo isso roda antes de a espera ser reagendada).
            flow.resume()
            flow.kill()
            self._emit(flow)

        self._call(go)

    @monitored("motor.replay")
    def replay(
        self,
        flow_id: str,
        request_text: str,
        count: int = 1,
        concurrent: bool = False,
        session: int | None = None,
        delay_ms: int = 0,
        body: bytes | None = None,
    ) -> None:
        """Envia `count` cópias com a requisição editada; aparecem como flows novos.

        Com `session`, os resultados vão para aquela sessão em vez da ativa; com
        `delay_ms`, cada cópia sai esse tempo depois da anterior; `body` substitui o corpo.
        """

        def go() -> None:
            copies = []
            for _ in range(count):
                copy = self._flows[flow_id].copy()
                copy.intercepted = False
                apply_request_text(copy.request, request_text)
                if body is not None:
                    copy.request.content = body
                copies.append(copy)
            if delay_ms <= 0:
                self._send(copies, concurrent, session)
                return
            for index, copy in enumerate(copies):
                self._loop.call_later(
                    index * delay_ms / 1000, self._send, [copy], concurrent, session
                )

        self._call(go)

    @monitored("motor.compose")
    def compose(self, request_text: str) -> None:
        """Envia uma requisição criada do zero. ValueError se o texto for inválido."""

        def go() -> None:
            request = http.Request.make("GET", "http://localhost/")
            apply_request_text(request, request_text)
            client = connection.Client(
                peername=("", 0), sockname=("", 0), timestamp_start=request.timestamp_start
            )
            flow = http.HTTPFlow(client, connection.Server(address=(request.host, request.port)))
            flow.request = request
            if "host" not in request.headers:
                request.host_header = url_parser.hostport(
                    request.scheme, request.host, request.port
                )
            self._send([flow], concurrent=False, session=None)

        self._call(go)

    def set_notes(self, flow_id: str, notes: str) -> None:
        def go() -> None:
            flow = self._flows[flow_id]
            flow.comment = notes
            self._emit(flow)

        self._call(go)

    @monitored("motor.terminate")
    def terminate(self, flow_id: str) -> None:
        """Derruba a conexão de uma requisição em andamento. ValueError se já acabou."""

        def go() -> None:
            flow = self._flows[flow_id]
            handler = next(
                (h for h in self._connections() if h.client.id == flow.client_conn.id), None
            )
            if handler is None:
                raise ValueError(tr("A conexão desta requisição já foi encerrada."))
            if flow.intercepted:
                flow.resume()
            handler.close_connection(handler.client)

        self._call(go)

    def active_connections(self) -> list[str]:
        """Uma linha por conexão aberta agora: cliente → servidor."""

        def describe(handler: ConnectionHandler) -> str:
            # O destino fica no flow: o contexto da conexão não guarda o servidor do HTTP.
            flow = next(
                (
                    flow
                    for flow in reversed(self._flows.values())
                    if flow.client_conn.id == handler.client.id
                ),
                None,
            )
            server = flow.server_conn if flow else None
            destination = _address(server.address) if server else "—"
            tls = f"TLS {server.sni}" if server and server.tls and server.sni else "sem TLS"
            return f"{_address(handler.client.peername)}  →  {destination}  ({tls})"

        def read() -> list[str]:
            return [describe(handler) for handler in self._connections()]

        return self._call(read)

    # --- sessão -------------------------------------------------------------

    @monitored("motor.save_session")
    def save_session(
        self, path: Path, only: set[str] | None = None, session: int | None = None
    ) -> int:
        """Grava flows e devolve quantos: os de `only`, ou os de `session`, ou todos.

        O sufixo escolhe o formato: .har, .csv (resumo), os do Charles (.chlsj, .chlsx/.xml,
        .trace, .chls) ou o formato do mitmproxy. Levanta ValueError se não conseguir.
        """

        def chosen() -> list[http.HTTPFlow]:
            flows = self._session_flows(session)
            return [flow for flow in flows if only is None or flow.id in only]

        if path.suffix.lower() in charles_export.SUFFIXES:
            # Fora da thread do proxy: o .chls passa pelo próprio Charles e leva segundos.
            copies = self._call(lambda: [flow.copy() for flow in chosen()])
            charles_export.save(copies, path)
            return len(copies)

        def go() -> int:
            flows = chosen()
            self._write_session(path, flows)
            return len(flows)

        return self._call(go)

    @monitored("motor.load_session")
    def load_session(self, path: Path, session: int | None = None) -> int:
        """Acrescenta os flows HTTP de um arquivo à sessão (a ativa, por padrão).

        Aceita HAR, o formato do mitmproxy, os do Charles e do Fiddler
        (charles_io.SUFFIXES) e capturas de pacotes (pcap_io.SUFFIXES). Devolve
        quantos carregou; levanta ValueError se o arquivo não puder ser lido.

        O arquivo é lido na thread de quem chama (pode demorar em arquivos grandes, então
        chame fora da thread da interface); o proxy só para o instante de receber os flows.
        """
        suffix = path.suffix.lower()
        if suffix in charles_io.SUFFIXES:
            flows: list[Flow] = list(charles_io.load(path))
        elif suffix in pcap_io.SUFFIXES:
            flows = list(pcap_io.load(path))
        else:
            try:
                flows = io.read_flows_from_paths([str(path)])
            except exceptions.FlowReadException as error:
                raise ValueError(
                    tr("Não consegui ler {name}: {error}").format(name=path.name, error=error)
                ) from error
        loaded = [item for item in flows if isinstance(item, http.HTTPFlow) and item.request]

        def adopt() -> int:
            for item in loaded:
                item.intercepted = False
                self._adopt(item, session)
            return len(loaded)

        return self._call(adopt)

    def copy_to_session(self, flow_ids: set[str], session: int) -> int:
        """Copia flows para outra sessão (ganham ids novos). Devolve quantos copiou."""

        def go() -> int:
            originals = [flow for flow in self._flows.values() if flow.id in flow_ids]
            for original in originals:
                copy = original.copy()
                copy.intercepted = False
                self._adopt(copy, session)
            return len(originals)

        return self._call(go)

    def remove(self, flow_ids: set[str]) -> None:
        """Esquece os flows indicados (avisa por `on_removed`); os pausados são liberados."""
        self._call(lambda: self._remove(flow_ids & self._flows.keys()))

    def clear(self, session: int | None = None) -> set[str]:
        """Esquece os flows da sessão (ou de todas), menos os pausados.

        Avisa por `on_removed` e devolve os ids que ficaram naquela sessão.
        """
        return self._call(lambda: self._clear(session))

    # --- interno ------------------------------------------------------------

    def _run(self) -> None:
        try:
            asyncio.run(self._serve())
        except Exception:
            log.exception("O motor do proxy parou")

    async def _serve(self) -> None:
        self._loop = asyncio.get_running_loop()
        opts = options.Options(listen_host=self._host, listen_port=self._port)
        self._master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        # Ordem: a interface web responde antes das ferramentas mexerem na requisição,
        # e a lista e os breakpoints (_Tap) veem a requisição já alterada por elas.
        self._master.addons.add(
            RemoteControl(_Control(self)),
            self._tools,
            # Depois do TlsConfig (que vem com o master): ele cria a conexão TLS que este usa.
            self._tools.client_certificates,
            _Tap(self),
        )
        # O errorcheck do mitmproxy encerra o processo (sys.exit) a qualquer erro
        # logado durante a subida, inclusive os da interface; start() já confere a porta.
        self._master.addons.remove(self._master.addons.get("errorcheck"))
        self._ready.set()
        try:
            await self._master.run()
        finally:
            await self._tools.relay.close()

    def _call[T](self, fn: Callable[[], T]) -> T:
        future: Future[T] = Future()

        def run() -> None:
            try:
                future.set_result(fn())
            except Exception as error:
                future.set_exception(error)

        self._loop.call_soon_threadsafe(run)
        return future.result(timeout=10)

    def _connections(self) -> list[ConnectionHandler]:
        server = self._master.addons.get("proxyserver")
        return list(server.connections.values()) if server else []

    def _send(self, flows: list[http.HTTPFlow], concurrent: bool, session: int | None) -> None:
        for flow in flows:
            self._session_of[flow.id] = self.active_session if session is None else session
        self._master.options.update(client_replay_concurrency=-1 if concurrent else 1)
        self._master.commands.call("replay.client", flows)

    def _session_flows(self, session: int | None) -> list[http.HTTPFlow]:
        return [
            flow
            for flow in self._flows.values()
            if session is None or self._session_of.get(flow.id) == session
        ]

    def _write_session(self, path: Path, flows: list[http.HTTPFlow]) -> None:
        if path.suffix.lower() == ".csv":
            charles_io.export_csv(flows, path)
        elif path.suffix.lower() == ".har":
            self._master.commands.call("save.har", flows, str(path))
        else:
            with path.open("wb") as file:
                writer = io.FlowWriter(file)
                for flow in flows:
                    writer.add(flow)

    def _adopt(self, flow: http.HTTPFlow, session: int | None) -> None:
        """Põe na sessão um flow que não veio do tráfego (arquivo aberto ou cópia)."""
        self._session_of[flow.id] = self.active_session if session is None else session
        self._emit(flow, force=True)

    def _remove(self, flow_ids: set[str]) -> None:
        for flow_id in flow_ids:
            flow = self._flows.pop(flow_id)
            self._session_of.pop(flow_id, None)
            if flow.live:
                self._forgotten.add(flow_id)
            if flow.intercepted:
                flow.resume()
        self._on_removed(flow_ids)

    def _clear(self, session: int | None) -> set[str]:
        in_session = self._session_flows(session)
        self._remove({flow.id for flow in in_session if not flow.intercepted})
        return {flow.id for flow in in_session if flow.intercepted}

    def _pause_if_matched(self, flow: http.HTTPFlow, phase: Phase) -> None:
        if flow.is_replay or flow.error:
            return
        config = self._tools.settings.breakpoints
        target = target_of(flow.request)
        by_location = config.enabled and any(
            breakpoint_.enabled
            and getattr(breakpoint_, phase)
            and breakpoint_.location.matches(target)
            for breakpoint_ in config.items
        )
        if by_location or (self._breakpoint and self._breakpoint(flow)):
            flow.intercept()

    def _row_of(self, flow: http.HTTPFlow, target: Target) -> FlowRow:
        request, response = flow.request, flow.response
        view = self._tools.settings.view
        default_port = request.port in (80, 443)
        host = request.pretty_host if default_port else f"{request.pretty_host}:{request.port}"
        duration = None
        if response and response.timestamp_end:
            duration = int((response.timestamp_end - request.timestamp_start) * 1000)
        highlight = next(
            (h for h in view.highlights if h.enabled and h.location.matches(target)), None
        )
        breakpoints = self._tools.settings.breakpoints
        by_location = breakpoints.enabled and any(
            item.enabled and (item.request or item.response) and item.location.matches(target)
            for item in breakpoints.items
        )
        return FlowRow(
            id=flow.id,
            method=request.method,
            host=f"{request.scheme}://{host}",
            path=request.path,
            status="erro" if flow.error else str(response.status_code) if response else "",
            content_type=response.headers.get("content-type", "") if response else "",
            size=len(response.raw_content or b"") if response else 0,
            started=request.timestamp_start,
            duration_ms=duration,
            intercepted=flow.intercepted,
            matches=self._view_filter is None or bool(self._view_filter(flow)),
            focused=any_matches(view.focused, target),
            color=highlight.color if highlight else "",
            notes=flow.comment,
            session=self._session_of[flow.id],
            extra=tuple(
                request.headers.get(name) or (response.headers.get(name, "") if response else "")
                for name in view.header_columns
            ),
            breakpoint=by_location or bool(self._breakpoint and self._breakpoint(flow)),
        )

    def _emit(self, flow: http.HTTPFlow, force: bool = False) -> None:
        if flow.id in self._forgotten:
            finished = flow.error is not None or (flow.response and flow.websocket is None)
            if finished:
                self._forgotten.discard(flow.id)
            return
        known = flow.id in self._flows
        target = target_of(flow.request)
        wanted = self.recording and self._tools.settings.recording.records(target)
        # Flow pausado sempre aparece, senão a requisição fica presa sem ninguém ver.
        if not (force or wanted or flow.intercepted or known):
            return
        self._flows[flow.id] = flow
        session = self._session_of.setdefault(flow.id, self.active_session)
        self._on_row(self._row_of(flow, target))
        if not known:
            self._drop_oldest_over_limit(session)

    def _drop_oldest_over_limit(self, session: int) -> None:
        limit = self._tools.settings.recording.max_flows
        in_session = self._session_flows(session)
        excess = len(in_session) - limit
        if limit > 0 and excess > 0:
            removable = [flow.id for flow in in_session if not flow.intercepted][:excess]
            self._remove(set(removable))
