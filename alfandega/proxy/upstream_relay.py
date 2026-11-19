"""Relé local para o proxy externo: recebe como proxy HTTP e sai direto, por SOCKS5 ou por um
proxy HTTP com Basic ou NTLM.

O mitmproxy só fala com proxy externo HTTP e Basic. Para o resto ele é apontado para uma porta
deste relé, que entende CONNECT e requisições em forma absoluta e faz a parte difícil na saída.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import re
import socket
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine
from dataclasses import dataclass, field
from http import HTTPStatus
from typing import Any, Literal
from urllib.parse import urlsplit

from alfandega.core import ntlm

from ..i18n import tr

log = logging.getLogger(__name__)

HEAD_LIMIT = 64 * 1024  # linha inicial + cabeçalhos
BODY_LIMIT = 16 * 1024 * 1024  # corpo guardado para repetir a requisição durante o NTLM
TIMEOUT = 20.0  # para conectar e negociar; o túnel pronto não tem prazo

_CHUNK = 64 * 1024
_BROKEN = (OSError, EOFError, ValueError, asyncio.LimitOverrunError)
_ESTABLISHED = b"HTTP/1.1 200 Connection established\r\n\r\n"

_REQUEST_LINE = re.compile(r"(\S+) (\S+) HTTP/1\.[01]")
_STATUS_LINE = re.compile(r"HTTP/1\.[01] (\d{3})(?: .*)?")
_FIELD_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_CHUNK_LINE = re.compile(rb"([0-9A-Fa-f]+)[ \t]*(?:;[^\r\n]*)?\r\n")
_NTLM_CHALLENGE = re.compile(r"(?:^|,)\s*NTLM\s+([A-Za-z0-9+/]+=*)\s*(?:,|$)", re.IGNORECASE)

_UPSTREAM = {"http": tr("O proxy externo"), "socks5": "O servidor SOCKS"}
_SOCKS_ERRORS = {
    1: tr("falha geral"),
    2: tr("conexão proibida pelas regras do servidor"),
    3: tr("rede inalcançável"),
    4: tr("host inalcançável"),
    5: tr("conexão recusada"),
    6: tr("tempo esgotado"),
    7: tr("comando não suportado"),
    8: tr("tipo de endereço não suportado"),
}


@dataclass(frozen=True)
class Route:
    """Como sair para a internet."""

    kind: Literal["direct", "http", "socks5"]
    host: str = ""
    port: int = 0
    # basic/ntlm para http; no socks5, basic é usuário e senha da RFC 1929.
    authentication: Literal["none", "basic", "ntlm"] = "none"
    username: str = ""
    password: str = field(default="", repr=False)
    domain: str = ""

    def __post_init__(self) -> None:
        if self.kind != "direct" and not (self.host and 0 < self.port < 65536):
            raise ValueError(tr("Informe o endereço e a porta (1 a 65535) do proxy externo."))
        if self.kind == "socks5" and self.authentication == "ntlm":
            raise ValueError(tr("SOCKS5 não tem NTLM: use usuário e senha."))
        if (
            self.kind == "socks5"
            and max(len(self.username.encode()), len(self.password.encode())) > 255
        ):
            raise ValueError(tr("No SOCKS5, usuário e senha têm no máximo 255 bytes cada."))


class _Failure(Exception):
    """Falha que vira uma resposta HTTP de erro para quem pediu; a mensagem vai para a tela."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class _Stream:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter


@dataclass(frozen=True)
class _Head:
    """Linha inicial e cabeçalhos de uma mensagem HTTP/1.x, com os bytes como chegaram."""

    raw: bytes
    start: tuple[str, ...]  # (método, alvo) numa requisição; (status,) numa resposta
    fields: tuple[tuple[str, str], ...]  # nomes em minúsculas

    @property
    def first_line(self) -> str:
        return self.raw.split(b"\r\n", 1)[0].decode("latin-1")

    @property
    def status(self) -> int:
        return int(self.start[0])

    def header(self, name: str) -> str:
        """Todos os valores do cabeçalho, separados por vírgula (RFC 9110 §5.3)."""
        return ", ".join(value for field_name, value in self.fields if field_name == name)

    def with_authorization(self, value: str | None, *, keep_alive: bool = False) -> bytes:
        """Os mesmos bytes, com Proxy-Authorization trocado por `value` (ou removido).

        Com `keep_alive`, pede também que a conexão continue aberta depois da resposta.
        """
        dropped = (b"proxy-authorization:", b"connection:", b"proxy-connection:")
        lines = [
            line
            for line in self.raw.split(b"\r\n")[:-2]
            if not line.lower().startswith(dropped if keep_alive else dropped[0])
        ]
        if value:
            lines.append(b"Proxy-Authorization: " + value.encode())
        if keep_alive:
            lines.append(b"Connection: keep-alive")
        return b"\r\n".join(lines) + b"\r\n\r\n"


def _parse(raw: bytes, start_line: re.Pattern[str]) -> _Head:
    first, *lines = raw.decode("latin-1").split("\r\n")[:-2]
    match = start_line.fullmatch(first)
    if not match:
        raise ValueError(tr("linha inicial inválida: {first!r}").format(first=first[:100]))
    fields: list[tuple[str, str]] = []
    for line in lines:
        name, colon, value = line.partition(":")
        if not colon or not _FIELD_NAME.fullmatch(name):
            raise ValueError(tr("cabeçalho inválido: {line!r}").format(line=line[:100]))
        fields.append((name.lower(), value.strip(" \t")))
    return _Head(raw, match.groups(), tuple(fields))


async def _read_head(reader: asyncio.StreamReader, start_line: re.Pattern[str]) -> _Head | None:
    """O próximo cabeçalho; None se a conexão fechou antes dele terminar."""
    try:
        raw = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError:
        return None
    except asyncio.LimitOverrunError as error:
        raise ValueError(
            tr("cabeçalho maior que {valor} KiB").format(valor=HEAD_LIMIT // 1024)
        ) from error
    return _parse(raw, start_line)


def _is_chunked(head: _Head) -> bool:
    return head.header("transfer-encoding").lower().rstrip().endswith("chunked")


def _content_length(head: _Head) -> int:
    value = head.header("content-length")
    if value and not (value.isascii() and value.isdigit()):
        raise ValueError(tr("Content-Length inválido: {value!r}").format(value=value[:40]))
    return int(value or 0)


async def _exactly(reader: asyncio.StreamReader, count: int) -> AsyncIterator[bytes]:
    while count:
        piece = await reader.read(min(count, _CHUNK))
        if not piece:
            raise EOFError(tr("a conexão fechou no meio do corpo"))
        count -= len(piece)
        yield piece


async def _body(reader: asyncio.StreamReader, head: _Head) -> AsyncIterator[bytes]:
    """O corpo como está no fio (chunked continua chunked), em pedaços."""
    if not _is_chunked(head):
        async for piece in _exactly(reader, _content_length(head)):
            yield piece
        return
    while True:
        line = await reader.readuntil(b"\r\n")
        size = _CHUNK_LINE.fullmatch(line)
        if not size:
            raise ValueError(tr("corpo chunked inválido"))
        yield line
        if not int(size[1], 16):
            break
        async for piece in _exactly(reader, int(size[1], 16) + 2):  # dados + CRLF
            yield piece
    while (line := await reader.readuntil(b"\r\n")) != b"\r\n":
        yield line  # trailers
    yield line


async def _buffer(reader: asyncio.StreamReader, head: _Head) -> bytes:
    too_large = _Failure(
        413,
        tr(
            "O corpo passa de {valor} MiB, o limite para repeti-lo na "
            "autenticação NTLM do proxy externo."
        ).format(valor=BODY_LIMIT // 2**20),
    )
    if _content_length(head) > BODY_LIMIT:
        raise too_large
    body = bytearray()
    async for piece in _body(reader, head):
        body += piece
        if len(body) > BODY_LIMIT:
            raise too_large
    return bytes(body)


def _authority(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _who(route: Route, host: str = "", port: int = 0) -> str:
    """Quem pode falhar na saída, para as mensagens de erro."""
    if route.kind == "direct":
        return _authority(host, port)
    return f"{_UPSTREAM[route.kind]} {_authority(route.host, route.port)}"


def _broken(who: str, error: BaseException) -> _Failure:
    if isinstance(error, ValueError):
        return _Failure(
            502, tr("{who} respondeu algo inválido: {error}.").format(who=who, error=error)
        )
    return _Failure(502, tr("{who} fechou a conexão antes da hora.").format(who=who))


def _refused(route: Route) -> _Failure:
    if route.authentication == "none":
        return _Failure(
            407,
            tr("{who} pede usuário e senha, mas a rota não tem nenhum.").format(who=_who(route)),
        )
    return _Failure(407, tr("{who} recusou o usuário e a senha.").format(who=_who(route)))


def _basic(route: Route) -> str | None:
    if route.authentication != "basic":
        return None
    credentials = f"{route.username}:{route.password}".encode()
    return "Basic " + base64.b64encode(credentials).decode()


def _target(head: _Head) -> tuple[str, int]:
    """Destino de um CONNECT (host:porta) ou de uma requisição em forma absoluta (http://...)."""
    method, target = head.start
    try:
        url = urlsplit(f"//{target}" if method == "CONNECT" else target)
        port = url.port or (None if method == "CONNECT" else 80)
    except ValueError:
        url, port = None, None
    if not (url and url.hostname and port) or (method != "CONNECT" and url.scheme != "http"):
        raise _Failure(
            400,
            tr(
                "Destino inválido: {target}. O relé aceita CONNECT host:porta e "
                "requisições http:// em forma absoluta."
            ).format(target=target[:200]),
        )
    return url.hostname, port


async def _connect(host: str, port: int) -> _Stream:
    try:
        reader, writer = await asyncio.open_connection(host, port, limit=HEAD_LIMIT)
    except OSError as error:
        reason = error.strerror or str(error)
        message = tr("Não foi possível conectar a {authority}: {reason}.").format(
            authority=_authority(host, port), reason=reason
        )
        raise _Failure(502, message) from error
    return _Stream(reader, writer)


async def _send(stream: _Stream, head: bytes, body: bytes = b"") -> None:
    stream.writer.write(head + body)
    await stream.writer.drain()


async def _read_response(stream: _Stream, who: str) -> _Head:
    try:
        response = await _read_head(stream.reader, _STATUS_LINE)
    except _BROKEN as error:
        raise _broken(who, error) from error
    if response is None:
        raise _Failure(502, tr("{who} fechou a conexão sem responder.").format(who=who))
    return response


async def _discard_body(stream: _Stream, response: _Head, request: _Head, who: str) -> None:
    """Lê e descarta o corpo do 407, para a mesma conexão seguir com o NTLM."""
    if request.start[0] == "HEAD":
        return
    if not _is_chunked(response) and not response.header("content-length"):
        raise _Failure(
            502,
            tr("{who} não mantém a conexão aberta após o 407; o NTLM depende dela.").format(
                who=who
            ),
        )
    async for _ in _body(stream.reader, response):
        pass


async def _ntlm_start(stream: _Stream, route: Route, request: _Head, body: bytes) -> _Head | None:
    """Manda a mensagem NTLM tipo 1, lê o desafio e manda a tipo 3, na mesma conexão.

    Devolve a resposta se o proxy atendeu sem pedir autenticação; senão None, e a resposta à
    tipo 3 fica para quem chamou.
    """
    who = _who(route)
    negotiate = base64.b64encode(ntlm.negotiate_message()).decode()
    # Um "Connection: close" do cliente fecharia a conexão no 407 e mataria o NTLM.
    await _send(stream, request.with_authorization(f"NTLM {negotiate}", keep_alive=True), body)
    response = await _read_response(stream, who)
    if response.status != 407:
        return response
    token = _NTLM_CHALLENGE.search(response.header("proxy-authenticate"))
    if not token:
        offered = response.header("proxy-authenticate") or "nada"
        raise _Failure(
            407,
            tr("{who} não oferece autenticação NTLM (oferece: {offered}).").format(
                who=who, offered=offered[:100]
            ),
        )
    await _discard_body(stream, response, request, who)
    challenge = ntlm.parse_challenge(base64.b64decode(token[1]))
    message = ntlm.authenticate_message(challenge, route.username, route.password, route.domain)
    authenticate = base64.b64encode(message).decode()
    await _send(stream, request.with_authorization(f"NTLM {authenticate}"), body)
    return None


async def _http_connect(stream: _Stream, route: Route, host: str, port: int) -> None:
    who, authority = _who(route), _authority(host, port)
    request = _parse(
        f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode(), _REQUEST_LINE
    )
    if route.authentication == "ntlm":
        response = await _ntlm_start(stream, route, request, b"")
        response = response or await _read_response(stream, who)
    else:
        await _send(stream, request.with_authorization(_basic(route)))
        response = await _read_response(stream, who)
    if response.status == 407:
        raise _refused(route)
    if not 200 <= response.status < 300:
        raise _Failure(
            502,
            tr("{who} recusou o túnel para {authority}: {first_line}.").format(
                who=who, authority=authority, first_line=response.first_line
            ),
        )


def _counted(text: str) -> bytes:
    data = text.encode()
    if len(data) > 255:
        raise _Failure(
            502,
            tr("O SOCKS5 não aceita nomes com mais de 255 bytes: {text}…").format(text=text[:60]),
        )
    return bytes([len(data)]) + data


async def _socks5(stream: _Stream, route: Route, host: str, port: int) -> None:
    """CONNECT do SOCKS5 (RFC 1928) pelo nome, com usuário e senha opcionais (RFC 1929)."""
    who, reader, writer = _who(route), stream.reader, stream.writer
    with_password = route.authentication == "basic"
    writer.write(b"\x05\x02\x00\x02" if with_password else b"\x05\x01\x00")
    version, method = await reader.readexactly(2)
    if version != 5:
        raise ValueError(tr("não é um servidor SOCKS5"))
    if method == 2 and with_password:
        writer.write(b"\x01" + _counted(route.username) + _counted(route.password))
        if (await reader.readexactly(2))[1] != 0:
            raise _Failure(502, tr("{who} recusou o usuário e a senha.").format(who=who))
    elif method != 0:
        problem = (
            tr("não aceitou o usuário e a senha") if with_password else tr("pede usuário e senha")
        )
        raise _Failure(
            502,
            tr("{who} {problem}, e a rota não tem outra forma de entrar.").format(
                who=who, problem=problem
            ),
        )
    writer.write(b"\x05\x01\x00\x03" + _counted(host) + port.to_bytes(2, "big"))
    _, reply, _, address_type = await reader.readexactly(4)
    if reply:
        reason = _SOCKS_ERRORS.get(reply, f"erro {reply}")
        raise _Failure(
            502,
            tr("{who} não conectou a {authority}: {reason}.").format(
                who=who, authority=_authority(host, port), reason=reason
            ),
        )
    if address_type == 3:
        address_length = (await reader.readexactly(1))[0]
    elif address_type in (1, 4):
        address_length = 4 if address_type == 1 else 16
    else:
        raise ValueError(
            tr("tipo de endereço SOCKS desconhecido ({address_type})").format(
                address_type=address_type
            )
        )
    await reader.readexactly(address_length + 2)


async def _negotiate(route: Route, host: str, port: int) -> _Stream:
    """Conexão de bytes até host:port pela rota, já negociada."""
    if route.kind == "direct":
        return await _connect(host, port)
    stream = await _connect(route.host, route.port)
    try:
        if route.kind == "socks5":
            await _socks5(stream, route, host, port)
        else:
            await _http_connect(stream, route, host, port)
    except BaseException:
        stream.writer.close()
        raise
    return stream


async def _copy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Copia até o fim e fecha só a escrita do outro lado (meio-fechamento)."""
    while data := await reader.read(_CHUNK):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()


async def _send_request(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    head: _Head,
    authorization: str | None,
) -> None:
    """Uma requisição e seu corpo; com `authorization`, troca a autorização do proxy."""
    writer.write(head.raw if authorization is None else head.with_authorization(authorization))
    async for piece in _body(reader, head):
        writer.write(piece)
        await writer.drain()


async def _copy_requests(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, authorization: str
) -> None:
    """Repassa as requisições uma a uma, cada uma com a autorização: Basic vale por requisição."""
    while head := await _read_head(reader, _REQUEST_LINE):
        await _send_request(reader, writer, head, authorization)
        if head.header("upgrade"):
            break  # depois do 101 a conexão deixa de ser HTTP
    await _copy(reader, writer)


async def _pipe(
    client: _Stream, upstream: _Stream, upload: Coroutine[Any, Any, None] | None = None
) -> None:
    """Liga as duas pontas até ambas fecharem; se uma quebrar, as duas caem."""
    try:
        async with asyncio.TaskGroup() as group:
            group.create_task(upload or _copy(client.reader, upstream.writer))
            group.create_task(_copy(upstream.reader, client.writer))
    except* _BROKEN:
        pass
    finally:
        upstream.writer.close()


async def _reply(client: _Stream, status: int, message: str, linger: float) -> None:
    """Responde o erro e espera o cliente parar de mandar, para a resposta não virar um RST."""
    body = f"{message}\n".encode()
    client.writer.write(
        f"HTTP/1.1 {status} {HTTPStatus(status).phrase}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
        + body
    )
    with contextlib.suppress(*_BROKEN):
        client.writer.write_eof()
        async with asyncio.timeout(linger):
            while await client.reader.read(_CHUNK):
                pass


class Relay:
    """Portas locais em 127.0.0.1 que levam conexões pela rota pedida.

    `proxy_listener` e `fixed_listener` são síncronos e devem ser chamados na thread do laço
    asyncio: a porta é aberta na hora e passa a ser atendida assim que o laço tiver a vez. Pedir
    de novo a mesma rota (e destino) devolve a mesma porta.
    """

    def __init__(self, timeout: float = TIMEOUT) -> None:
        self._timeout = timeout
        self._listeners: dict[tuple[object, ...], tuple[int, asyncio.Task[asyncio.Server]]] = {}
        self._connections: set[asyncio.Task[None]] = set()

    def proxy_listener(self, route: Route) -> int:
        """Porta local que aceita CONNECT e requisições absolute-form e as manda pela rota."""
        return self._listen(("proxy", route), lambda client: self._serve_proxy(route, client))

    def fixed_listener(self, route: Route, host: str, port: int) -> int:
        """Porta local que liga cada conexão a host:port pela rota (encaminhamento de porta)."""
        return self._listen(
            ("fixed", route, host, port),
            lambda client: self._serve_fixed(route, host, port, client),
        )

    async def close(self) -> None:
        """Fecha todas as portas e derruba as conexões abertas."""
        starting = [task for _, task in self._listeners.values()]
        self._listeners.clear()
        started = await asyncio.gather(*starting, return_exceptions=True)
        servers = [server for server in started if isinstance(server, asyncio.Server)]
        for server in servers:
            server.close()
        for connection in self._connections:
            connection.cancel()
        await asyncio.gather(*self._connections, return_exceptions=True)
        for server in servers:
            await server.wait_closed()

    def _listen(
        self, key: tuple[object, ...], serve: Callable[[_Stream], Coroutine[Any, Any, None]]
    ) -> int:
        if key in self._listeners:
            return self._listeners[key][0]
        loop = asyncio.get_running_loop()
        listening = socket.create_server(("127.0.0.1", 0))

        def accepted(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            connection = loop.create_task(self._handle(serve, _Stream(reader, writer)))
            self._connections.add(connection)
            connection.add_done_callback(self._connections.discard)

        server = asyncio.start_server(accepted, sock=listening, limit=HEAD_LIMIT)
        port: int = listening.getsockname()[1]
        self._listeners[key] = (port, loop.create_task(server))
        return port

    async def _handle(
        self, serve: Callable[[_Stream], Coroutine[Any, Any, None]], client: _Stream
    ) -> None:
        try:
            await serve(client)
        except Exception:
            log.exception("Erro inesperado no relé do proxy externo")
        finally:
            client.writer.close()

    async def _within[T](self, operation: Awaitable[T], who: str) -> T:
        """Prazo para conectar e negociar; erros de rede viram respostas 502/504."""
        try:
            return await asyncio.wait_for(operation, self._timeout)
        except TimeoutError as error:
            raise _Failure(
                504,
                tr("{who} não respondeu em {timeout:g} s.").format(who=who, timeout=self._timeout),
            ) from error
        except _BROKEN as error:
            raise _broken(who, error) from error

    async def _open(self, route: Route, host: str, port: int) -> _Stream:
        return await self._within(_negotiate(route, host, port), _who(route, host, port))

    async def _serve_fixed(self, route: Route, host: str, port: int, client: _Stream) -> None:
        try:
            upstream = await self._open(route, host, port)
        except _Failure as failure:
            log.warning("Encaminhamento para %s falhou: %s", _authority(host, port), failure)
            return
        await _pipe(client, upstream)

    async def _serve_proxy(self, route: Route, client: _Stream) -> None:
        try:
            await self._forward(route, client)
        except _Failure as failure:
            log.warning("Relé do proxy externo respondeu %d: %s", failure.status, failure)
            await _reply(client, failure.status, str(failure), self._timeout)

    async def _read_request(self, route: Route, client: _Stream) -> tuple[_Head, bytes] | None:
        """O cabeçalho do pedido e, se o NTLM vai repetir a requisição, o corpo guardado."""
        try:
            async with asyncio.timeout(self._timeout):
                head = await _read_head(client.reader, _REQUEST_LINE)
                if head is None:
                    return None
                _content_length(head)  # confere já, para o erro ser do cliente
                repeats = route.kind == "http" and route.authentication == "ntlm"
                repeats = repeats and head.start[0] != "CONNECT"
                return head, await _buffer(client.reader, head) if repeats else b""
        except (ValueError, asyncio.LimitOverrunError) as error:
            raise _Failure(400, tr("Requisição inválida: {error}.").format(error=error)) from error
        except (OSError, EOFError):  # inclui o prazo esgotado: o cliente sumiu
            return None

    async def _forward(self, route: Route, client: _Stream) -> None:
        request = await self._read_request(route, client)
        if request is None:
            return
        head, body = request
        host, port = _target(head)
        if head.start[0] == "CONNECT":
            upstream = await self._open(route, host, port)
            client.writer.write(_ESTABLISHED)
            await _pipe(client, upstream)
        elif route.kind != "http":  # a origem aceita a forma absoluta (RFC 9112 §3.2.2)
            upstream = await self._open(route, host, port)
            upstream.writer.write(head.raw)
            await _pipe(client, upstream)
        else:
            upstream = await self._http_request(route, head, body, client)
            authorization = _basic(route)
            upload = None  # NTLM autentica a conexão; sem autenticação não há o que mudar
            if authorization and not head.header("upgrade"):
                upload = _copy_requests(client.reader, upstream.writer, authorization)
            await _pipe(client, upstream, upload)

    async def _http_request(
        self, route: Route, head: _Head, body: bytes, client: _Stream
    ) -> _Stream:
        """Manda a primeira requisição pelo proxy HTTP e entrega a resposta dela ao cliente.

        Com NTLM a requisição autentica a conexão e vai duas vezes (por isso o corpo guardado).
        """
        who = _who(route)
        upstream = await self._within(_connect(route.host, route.port), who)
        try:
            if route.authentication == "ntlm":
                response = await self._within(_ntlm_start(upstream, route, head, body), who)
            else:
                response = None
                await _send_request(client.reader, upstream.writer, head, _basic(route))
            # Sem prazo aqui: esta é a resposta da origem, que pode demorar de verdade.
            response = response or await _read_response(upstream, who)
        except _BROKEN as error:
            upstream.writer.close()
            raise _broken(who, error) from error
        except BaseException:
            upstream.writer.close()
            raise
        if response.status == 407:
            upstream.writer.close()
            raise _refused(route)
        client.writer.write(response.raw)
        return upstream
