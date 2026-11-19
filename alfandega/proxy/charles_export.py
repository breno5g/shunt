"""Grava sessões nos formatos do Charles: JSON (.chlsj), XML (.chlsx, .xml), HTTP Trace
(.trace) e o nativo (.chls), este convertido pelo próprio Charles quando ele está instalado.

Cada transação sai no leiaute do `charles convert` do Charles 4.6.8 (charles_io lê os mesmos
arquivos), com o que o formato comporta. Diferenças de propósito em relação ao Charles:
- o corpo vai como trafegou na rede, ainda comprimido; o Charles grava o corpo descomprimido
  e marcado como "decoded", que não volta byte a byte;
- no JSON, corpo em texto só quando volta byte a byte, num charset que o Java e o Python
  leem igual; o resto vai em base64 (o Charles troca por "�" o que não decodifica);
- no XML, todo corpo vai em base64: lendo texto, o Charles põe um espaço antes de cada
  trecho que começa com espaço ou quebra de linha, e o XML troca "\\r\\n" por "\\n" (assim ele
  estraga até os XML que ele mesmo grava).
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from mitmproxy import connection, http

from .. import __version__
from ..i18n import tr
from .charles_io import CONVERT_TIMEOUT_S

_CHLS_HELP = tr(
    "o formato .chls só é gravado com o Charles instalado (comando 'charles' no PATH ou "
    "variável CHARLES_BIN). Salve como JSON do Charles (.chlsj), que o Charles também abre."
)
_XML_HEAD = (
    '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE charles-session SYSTEM '
    '"https://www.charlesproxy.com/dtd/charles-session-1_2.dtd">\n\n<charles-session>'
)
_ATTRIBUTE_ENTITIES = {'"': "&quot;", "\t": "&#9;", "\n": "&#10;", "\r": "&#13;"}
# Charsets que o Java e o Python decodificam igual (nome no Content-Type → codec do Python).
# Sem charset, o Charles usa ISO-8859-1.
_TEXT_CODECS = {
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "iso-8859-1": "latin-1",
    "iso8859-1": "latin-1",
    "latin1": "latin-1",
    "us-ascii": "ascii",
    "ascii": "ascii",
    "windows-1252": "cp1252",
    "cp1252": "cp1252",
}
# O que o Charles considera binário, e o XML 1.0 não aceita: o que está fora destas faixas.
_NOT_TEXT = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd]")
_CHARSET = re.compile(r";\s*charset\s*=\s*(.*?)\s*(?:;|$)", re.IGNORECASE)
_SURROGATE = re.compile("[\ud800-\udfff]")

Header = tuple[bytes, bytes]


@dataclass(frozen=True)
class _Message:
    """Pedido ou resposta, já nos termos do Charles."""

    first_line: bytes
    headers: Sequence[Header]
    body: bytes
    status: int | None
    mime_type: str | None
    charset: str | None
    content_encoding: str | None

    @property
    def head(self) -> bytes:
        """O cabeçalho como bloco HTTP/1: é o que o .trace guarda e o que conta como tamanho."""
        lines = [self.first_line, *(name + b": " + value for name, value in self.headers)]
        return b"".join(line + b"\r\n" for line in lines) + b"\r\n"


@dataclass(frozen=True)
class _Transaction:
    status: str
    method: str
    protocol_version: str
    scheme: str
    host: str
    port: int | None
    """None na porta padrão do esquema, como o Charles grava."""
    actual_port: int
    path: str
    query: str | None
    remote_host: str | None
    remote_ip: str | None
    client_ip: str | None
    client_port: int
    start: int | None
    """Os tempos são milissegundos desde a época, como o Date do Java."""
    request_begin: int | None
    request_complete: int | None
    response_begin: int | None
    end: int | None
    connect: int | None
    ssl: int | None
    tls_protocol: str | None
    cipher: str | None
    alpn: str | None
    notes: str | None
    exception: str | None
    request: _Message
    response: _Message | None


# --- De flow para transação -----------------------------------------------------------


def _str(value: bytes) -> str:
    return value.decode("utf-8", "surrogateescape")


def _ms(timestamp: float | None) -> int | None:
    return None if timestamp is None else round(timestamp * 1000)


def _diff(later: int | None, earlier: int | None) -> int | None:
    return None if later is None or earlier is None else later - earlier


def _message(
    first_line: bytes, headers: http.Headers, body: bytes | None, status: int | None = None
) -> _Message:
    content_type = headers.get("content-type")
    charset = _CHARSET.search(content_type or "")
    return _Message(
        first_line=first_line,
        headers=list(headers.fields),
        body=body or b"",
        status=status,
        mime_type=content_type.partition(";")[0].strip() if content_type is not None else None,
        charset=charset[1].strip('"') if charset else None,
        content_encoding=headers.get("content-encoding"),
    )


def _protocol_version(request: http.Request) -> str:
    # Com "HTTP/2.0" na transação, o Charles monta cabeçalhos HTTP/2, que recusam a primeira
    # linha (e sem ela o charles_io não acha a resposta). Com "HTTP/2" ele lê os cabeçalhos
    # como HTTP/1, e as primeiras linhas precisam continuar "HTTP/2.0" para o .trace.
    return "HTTP/2" if request.is_http2 else request.http_version


def _request(request: http.Request) -> _Message:
    data = request.data
    first_line = b" ".join((data.method, data.path, data.http_version))
    headers = request.headers.copy()
    if request.is_http2 and data.authority:
        headers.fields = ((b":authority", data.authority), *headers.fields)
    return _message(first_line, headers, request.raw_content)


def _response(response: http.Response) -> _Message:
    data = response.data
    first_line = b"%s %d" % (data.http_version, data.status_code)
    if data.reason:
        first_line += b" " + data.reason
    return _message(first_line, response.headers, response.raw_content, data.status_code)


def _status(flow: http.HTTPFlow) -> str:
    if flow.error:
        return "EXCEPTION"
    if flow.response:
        return "COMPLETE"
    # Ainda sem resposta: no Charles, "Connecting to remote host" ou "Waiting for response".
    connected = flow.server_conn.timestamp_tcp_setup is not None
    return "RECEIVED_REQUEST_BODY" if connected else "CONNECTING"


def _tls(flow: http.HTTPFlow) -> connection.Connection:
    """De onde vêm protocolo TLS, cifra e ALPN: a conexão com o servidor, se ela tiver TLS."""
    return flow.server_conn if flow.server_conn.tls_version else flow.client_conn


def _transaction(flow: http.HTTPFlow, opens_connection: bool) -> _Transaction:
    request, response, server = flow.request, flow.response, flow.server_conn
    path, question, query = request.path.partition("?")
    default_port = 443 if request.scheme == "https" else 80
    client = flow.client_conn.peername
    tls = _tls(flow)
    # Como no HAR do mitmproxy: só o primeiro flow de uma conexão pagou o connect e o TLS.
    setup = opens_connection and server.timestamp_start is not None
    tcp, handshake = _ms(server.timestamp_tcp_setup), _ms(server.timestamp_tls_setup)
    return _Transaction(
        status=_status(flow),
        method=request.method,
        protocol_version=_protocol_version(request),
        scheme=request.scheme,
        host=request.host,
        port=None if request.port == default_port else request.port,
        actual_port=server.address[1] if server.address else -1,
        path=path,
        query=query if question else None,
        remote_host=server.address[0] if server.address else None,
        remote_ip=server.peername[0] if server.peername else None,
        client_ip=client[0] if client and client[0] else None,
        client_port=client[1] if client and client[0] else 0,
        start=_ms(request.timestamp_start),
        request_begin=_ms(request.timestamp_start),
        request_complete=_ms(request.timestamp_end),
        response_begin=_ms(response.timestamp_start) if response else None,
        end=_ms(response.timestamp_end) if response else None,
        connect=_diff(tcp, _ms(server.timestamp_start)) if setup else None,
        ssl=_diff(handshake, tcp) if setup else None,
        tls_protocol=tls.tls_version,
        cipher=tls.cipher if tls.tls_version else None,
        alpn=tls.alpn.decode("ascii", "replace") if tls.tls_version and tls.alpn else None,
        notes=flow.comment or None,
        exception=flow.error.msg if flow.error else None,
        request=_request(request),
        response=_response(response) if response else None,
    )


def _transactions(flows: Sequence[http.HTTPFlow]) -> Iterator[_Transaction]:
    seen: set[str] = set()
    for flow in flows:
        yield _transaction(flow, flow.server_conn.id not in seen)
        seen.add(flow.server_conn.id)


# --- Valores derivados, com as contas do Charles --------------------------------------


def _iso(ms: int | None) -> str | None:
    if ms is None:
        return None
    return datetime.fromtimestamp(ms / 1000).astimezone().isoformat(timespec="milliseconds")


def _remote_address(t: _Transaction) -> str | None:
    """Como o InetAddress.toString() do Java: "nome/ip", ou "/ip" quando o nome é o ip."""
    if t.remote_ip is None:
        return None
    return f"{'' if t.remote_host == t.remote_ip else t.remote_host}/{t.remote_ip}"


def _sizes(message: _Message | None) -> tuple[int, int]:
    return (len(message.head), len(message.body)) if message else (0, 0)


def _speed(size: int, duration: int | None) -> int | None:
    if duration is None:
        return None
    return size * 1000 // duration if duration > 0 else 0


def _durations(t: _Transaction) -> dict[str, int | None]:
    """Durações (ms) e velocidades (bytes/s) nas contas que o Charles faz ao exportar."""
    idle = 0  # entre o início e o pedido, o que não foi DNS, connect nem TLS
    if t.request_begin is not None and t.start is not None:
        idle = t.request_begin - t.start - (t.connect or 0) - (t.ssl or 0)
    total = _diff(t.end, t.start)
    total = None if total is None else total - idle
    latency = _diff(t.response_begin, t.request_complete)
    if t.request_complete is None and t.response_begin is not None and t.start is not None:
        latency = t.response_begin - t.start - idle
    sent = t.request_complete if t.request_complete is not None else t.end
    request, response = _diff(sent, t.request_begin), _diff(t.end, t.response_begin)
    request_size, response_size = sum(_sizes(t.request)), sum(_sizes(t.response))
    return {
        "total": total,
        "request": request,
        "response": response,
        "latency": latency,
        "overallSpeed": _speed(request_size + response_size, total),
        "requestSpeed": _speed(request_size, request),
        "responseSpeed": _speed(response_size, response),
        "totalSize": request_size + response_size,
    }


def _text(message: _Message) -> str | None:
    """O corpo como texto, se o Charles o gravaria assim e ele volta byte a byte."""
    codec = _TEXT_CODECS.get((message.charset or "iso-8859-1").lower())
    if codec is None:
        return None
    try:
        text = message.body.decode(codec)
    except UnicodeDecodeError:
        return None
    bom = codec == "utf-8" and text.startswith("\ufeff")  # o Charles descartaria o BOM
    return None if bom or _NOT_TEXT.search(text) else text


def _encoded(body: bytes) -> str:
    return base64.b64encode(body).decode("ascii")


# --- JSON (.chlsj) --------------------------------------------------------------------


def _json_body(message: _Message) -> dict[str, Any]:
    text = _text(message)
    if text is None:
        return {"encoding": "base64", "encoded": _encoded(message.body)}
    return {"text": text, "charset": message.charset}


def _json_message(message: _Message | None) -> dict[str, Any]:
    headers, body = _sizes(message)
    item: dict[str, Any] = {}
    if message is not None and message.status is not None:
        item["status"] = message.status
    item["sizes"] = {"headers": headers, "body": body}
    item["mimeType"] = message and message.mime_type
    item["charset"] = message and message.charset
    item["contentEncoding"] = message and message.content_encoding
    if message is not None:
        item["header"] = {
            "firstLine": _str(message.first_line),
            "headers": [{"name": _str(n), "value": _str(v)} for n, v in message.headers],
        }
        if message.body:
            item["body"] = _json_body(message)
    return item


def _json_transaction(t: _Transaction) -> dict[str, Any]:
    d = _durations(t)
    item: dict[str, Any] = {
        "status": t.status,
        "method": t.method,
        "protocolVersion": t.protocol_version,
        "scheme": t.scheme,
        "host": t.host,
    }
    if t.port is not None:
        item["port"] = t.port
    item |= {
        "actualPort": t.actual_port,
        "path": t.path,
        "query": t.query,
        "remoteAddress": _remote_address(t),
        "clientAddress": f"/{t.client_ip}" if t.client_ip else None,
        "clientPort": t.client_port,
        "times": {
            "start": _iso(t.start),
            "requestBegin": _iso(t.request_begin),
            "requestComplete": _iso(t.request_complete),
            "responseBegin": _iso(t.response_begin),
            "end": _iso(t.end),
        },
        "durations": {
            "total": d["total"],
            "dns": None,
            "connect": t.connect,
            "ssl": t.ssl,
            "request": d["request"],
            "response": d["response"],
            "latency": d["latency"],
        },
        "speeds": {
            "overall": d["overallSpeed"],
            "request": d["requestSpeed"],
            "response": d["responseSpeed"],
        },
        "totalSize": d["totalSize"],
    }
    if t.tls_protocol:
        item["ssl"] = {"protocol": t.tls_protocol}
        if t.cipher:
            item["ssl"]["cipherSuite"] = t.cipher
    if t.alpn:
        item["alpn"] = {"protocol": t.alpn}
    if t.notes:
        item["notes"] = t.notes
    if t.exception is not None:
        item["exception"] = t.exception
    item["request"] = _json_message(t.request)
    item["response"] = _json_message(t.response)
    return item


def _json(flows: Sequence[http.HTTPFlow]) -> bytes:
    items = [_json_transaction(t) for t in _transactions(flows)]
    text = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
    # Bytes de cabeçalho que não são UTF-8 viram "\udcXX": JSON válido que o charles_io desfaz.
    return _SURROGATE.sub(lambda m: f"\\u{ord(m[0]):04x}", text).encode("utf-8")


# --- XML (.chlsx, .xml) ---------------------------------------------------------------


def _xml_safe(text: str) -> str:
    if _NOT_TEXT.search(text):
        raise ValueError(
            tr("{text!r} tem caracteres que o XML não aceita; salve em .chlsj ou .trace").format(
                text=text[:60]
            )
        )
    return text


def _attributes(pairs: Sequence[tuple[str, object]]) -> str:
    return "".join(
        f' {name}="{escape(_xml_safe(str(value)), _ATTRIBUTE_ENTITIES)}"'
        for name, value in pairs
        if value is not None
    )


def _cdata(text: str) -> str:
    return "<![CDATA[" + _xml_safe(text).replace("]]>", "]]]]><![CDATA[>") + "]]>"


def _xml_message(tag: str, message: _Message | None) -> str:
    headers, body = _sizes(message)
    attributes = _attributes(
        [
            ("status", message and message.status),
            ("headers", headers),
            ("body", body),
            ("mime-type", message and message.mime_type),
            ("charset", message and message.charset),
            ("contentEncoding", message and message.content_encoding),
        ]
    )
    if message is None:
        return f"\n<{tag}{attributes} />"
    out = [f"\n<{tag}{attributes}>\n<headers>"]
    out.append(f"\n<first-line>{_cdata(_str(message.first_line))}</first-line>")
    for name, value in message.headers:
        name_text, value_text = escape(_xml_safe(_str(name))), escape(_xml_safe(_str(value)))
        out.append(f"\n<header>\n<name>{name_text}</name>\n<value>{value_text}</value></header>")
    out.append("</headers>")
    if message.body:
        out.append(f'\n<body encoding="base64">{_cdata(_encoded(message.body))}</body>')
    out.append(f"</{tag}>")
    return "".join(out)


def _xml_transaction(t: _Transaction) -> str:
    d = _durations(t)
    times = [
        (name, value)
        for name, ms in [
            ("startTime", t.start),
            ("requestBeginTime", t.request_begin),
            ("requestTime", t.request_complete),
            ("responseTime", t.response_begin),
            ("endTime", t.end),
        ]
        for name, value in [(name, _iso(ms)), (f"{name}Millis", ms)]
    ]
    attributes = _attributes(
        [
            ("status", t.status),
            ("method", t.method),
            ("protocolVersion", t.protocol_version),
            ("protocol", t.scheme),
            ("host", t.host),
            ("port", t.port),
            ("actualPort", t.actual_port),
            ("path", t.path),
            ("query", t.query),
            ("remoteAddress", _remote_address(t)),
            ("clientAddress", f"/{t.client_ip}" if t.client_ip else None),
            ("clientPort", t.client_port),
            *times,
            ("duration", d["total"]),
            ("connectDuration", t.connect),
            ("sslDuration", t.ssl),
            ("requestDuration", d["request"]),
            ("responseDuration", d["response"]),
            ("latency", d["latency"]),
            ("overallSpeed", d["overallSpeed"]),
            ("requestSpeed", d["requestSpeed"]),
            ("responseSpeed", d["responseSpeed"]),
            ("totalSize", d["totalSize"]),
        ]
    )
    out = [f"\n<transaction{attributes}>"]
    if t.tls_protocol:
        tls = _attributes([("protocol", t.tls_protocol), ("cipherSuite", t.cipher)])
        out.append(f"\n<ssl{tls} />")
    if t.alpn:
        out.append(f"\n<alpn{_attributes([('protocol', t.alpn)])} />")
    out.append(_xml_message("request", t.request))
    out.append(_xml_message("response", t.response))
    out.append("</transaction>")
    return "".join(out)


def _xml(flows: Sequence[http.HTTPFlow]) -> bytes:
    transactions = "".join(_xml_transaction(t) for t in _transactions(flows))
    return f"{_XML_HEAD}{transactions}</charles-session>".encode()


# --- HTTP Trace (.trace) --------------------------------------------------------------


def _trace_block(key: str, content: bytes, marker_seed: int | None) -> bytes:
    """Trecho cru "Chave:<<MARCA"; como no Charles, a marca cresce até não aparecer no trecho."""
    marker = f"--EOF-{marker_seed or 0}-".encode()
    while marker in content:
        marker += b"0"
    return b"%s:<<%s\n%s\n%s\n" % (key.encode(), marker, content, marker)


def _trace_transaction(t: _Transaction) -> bytes:
    request_head, request_body = _sizes(t.request)
    response_head, response_body = _sizes(t.response)
    file = t.path + (f"?{t.query}" if t.query is not None else "")
    exception = None
    if t.exception is not None:
        exception = "com.xk72.proxy.ProxyException: " + " ".join(t.exception.splitlines())
    fields = [
        ("Method", t.method),
        ("Protocol-Version", t.protocol_version),
        ("Protocol", t.scheme),
        ("Host", t.host),
        ("Port", t.port),
        ("File", file),
        ("Remote-Address", t.remote_ip),
        ("Client-Address", t.client_ip),
        ("Start-Time", _iso(t.start)),
        ("Connect-Duration", t.connect),
        ("Request-Begin-Time", _iso(t.request_begin)),
        ("Request-Time", _iso(t.request_complete)),
        ("Response-Time", _iso(t.response_begin)),
        ("End-Time", _iso(t.end)),
        ("Request-Header-Size", request_head),
        ("Response-Header-Size", response_head),
        ("Request-Body-Size", request_body),
        ("Response-Body-Size", response_body),
        ("Exception", exception),
        ("Request-Body-Decoded", "false"),
        ("Response-Body-Decoded", "false"),
    ]
    lines = "".join(f"{key}: {value}\n" for key, value in fields if value is not None)
    out = [lines.encode("utf-8", "surrogateescape")]
    out.append(_trace_block("Request-Header", t.request.head, t.start))
    if t.response:
        out.append(_trace_block("Response-Header", t.response.head, t.start))
    if t.request.body:
        out.append(_trace_block("Request-Body", t.request.body, t.start))
    if t.response and t.response.body:
        out.append(_trace_block("Response-Body", t.response.body, t.start))
    return b"".join(out) + b"\n"


def _trace(flows: Sequence[http.HTTPFlow]) -> bytes:
    head = f"HTTP-Trace-Version: 1.0\nGenerator: Alfandega/{__version__}\n\n".encode()
    return head + b"".join(_trace_transaction(t) for t in _transactions(flows))


# --- Charles: nativo (.chls) ----------------------------------------------------------


def _chls(flows: Sequence[http.HTTPFlow]) -> bytes:
    """O .chls é serialização Java: grava o JSON e o próprio Charles converte, se estiver à mão."""
    charles = shutil.which("charles") or os.environ.get("CHARLES_BIN")
    if not charles:
        raise ValueError(_CHLS_HELP)
    with tempfile.TemporaryDirectory() as tmp:
        source, converted = Path(tmp) / "sessao.chlsj", Path(tmp) / "sessao.chls"
        source.write_bytes(_json(flows))
        # O Charles grava configuração e perfil na pasta pessoal ao sair; apontando a
        # "home" do Java para a pasta temporária, a do usuário (~/.charles) fica intacta.
        environment = {**os.environ, "JAVA_TOOL_OPTIONS": f"-Duser.home={tmp}"}
        try:
            subprocess.run(
                [charles, "convert", str(source), str(converted)],
                check=True,
                capture_output=True,
                timeout=CONVERT_TIMEOUT_S,
                env=environment,
            )
            data = converted.read_bytes()
        except (OSError, subprocess.SubprocessError) as error:
            raise ValueError(
                tr("o Charles não converteu a sessão; {CHLS_HELP}").format(CHLS_HELP=_CHLS_HELP)
            ) from error
    if not data:
        raise ValueError(
            tr("o Charles gravou um arquivo vazio; {CHLS_HELP}").format(CHLS_HELP=_CHLS_HELP)
        )
    return data


# --- API ------------------------------------------------------------------------------

_WRITERS: dict[str, Callable[[Sequence[http.HTTPFlow]], bytes]] = {
    ".chlsj": _json,
    ".chlsx": _xml,
    ".xml": _xml,
    ".trace": _trace,
    ".chls": _chls,
}
SUFFIXES = frozenset(_WRITERS)


def _write_atomically(path: Path, data: bytes) -> None:
    """Grava num temporário ao lado e troca de nome: ou fica o arquivo inteiro, ou nada."""
    # open() em vez de mkstemp: o arquivo nasce com as permissões de sempre (umask), não 0600.
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        temporary.replace(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def save(flows: Sequence[http.HTTPFlow], path: Path) -> None:
    """Grava os flows no formato do Charles escolhido pelo sufixo.

    Levanta ValueError se não conseguir.
    """
    writer = _WRITERS.get(path.suffix.lower())
    if writer is None:
        raise ValueError(
            tr("Formato do Charles não suportado: {valor}").format(valor=path.suffix or path.name)
        )
    try:
        _write_atomically(path, writer(flows))
    except OSError as error:
        raise ValueError(
            tr("Não foi possível gravar {name}: {valor}").format(
                name=path.name, valor=error.strerror or error
            )
        ) from error
    except ValueError as error:
        raise ValueError(
            tr("Não foi possível gravar {name}: {error}").format(name=path.name, error=error)
        ) from error
