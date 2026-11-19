"""Sessões de outros proxies: abre arquivos do Charles e do Fiddler e exporta um resumo em CSV.

Leitura, pelo sufixo: .chlsj (JSON do Charles), .chlsx/.xml (XML do Charles), .trace
(HTTP Trace do Charles), .saz (Fiddler) e .chls (nativo do Charles, convertido pelo próprio
Charles quando ele está instalado). Todo arquivo é tratado como entrada não confiável.
"""

from __future__ import annotations

import base64
import contextlib
import csv
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET
from xml.parsers import expat

from mitmproxy import connection, http
from mitmproxy.net import encoding
from mitmproxy.net.http import url as url_parser
from mitmproxy.net.http.http1 import assemble

from ..i18n import tr

MAX_SAZ_MEMBER_BYTES = 64 * 1024 * 1024
MAX_SAZ_TOTAL_BYTES = 1024 * 1024 * 1024
CONVERT_TIMEOUT_S = 60

CSV_COLUMNS: tuple[str, ...] = (
    "URL",
    tr("Status"),
    tr("Método"),
    tr("Protocolo"),
    tr("Tipo de conteúdo"),
    tr("Cliente"),
    tr("Servidor"),
    tr("Início"),
    tr("Duração (ms)"),
    tr("Latência (ms)"),
    tr("Cabeçalhos req. (bytes)"),
    tr("Corpo req. (bytes)"),
    tr("Cabeçalhos resp. (bytes)"),
    tr("Corpo resp. (bytes)"),
)

Header = tuple[bytes, bytes]
Address = tuple[str, int]

_CHLS_HELP = tr(
    "o formato .chls só abre com o Charles instalado (comando 'charles' no PATH ou variável "
    "CHARLES_BIN). No Charles, use File → Export Session e salve como HAR ou JSON (.chlsj)."
)
_CODINGS = frozenset({"gzip", "deflate", "br", "zstd"})
_SAZ_MEMBER = re.compile(r"raw/(\d+)_([csm])\.(?:txt|xml)", re.IGNORECASE)
_CDATA = re.compile(rb"<!\[CDATA\[.*?\]\]>", re.DOTALL)


@dataclass(frozen=True)
class _Entry:
    """Uma transação lida do arquivo, antes de virar flow."""

    method: str
    scheme: str
    host: str
    port: int
    path: str
    http_version: str
    request_headers: Sequence[Header]
    request_body: bytes
    response_line: str | None = None
    """Linha de status ("HTTP/1.1 200 OK"); None quando não houve resposta."""
    response_headers: Sequence[Header] = ()
    response_body: bytes = b""
    client: Address | None = None
    server_ip: str | None = None
    started: float | None = None
    request_start: float | None = None
    request_end: float | None = None
    response_start: float | None = None
    response_end: float | None = None


# --- Peças comuns ---------------------------------------------------------------------


def _bytes(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


def _time(value: str | None) -> float | None:
    if not value:
        return None
    moment = datetime.fromisoformat(value)
    # O Fiddler grava 0001-01-01 nos tempos que não mediu.
    return None if moment.year == 1 else moment.timestamp()


def _ip(value: str | None) -> str | None:
    """O Charles grava endereços no formato do Java: "nome/ip" ou "/ip"."""
    return (value or "").rpartition("/")[2] or None


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _target(path: str | None, query: str | None) -> str:
    return (path or "/") + (f"?{query}" if query else "")


def _base64(text: str) -> bytes:
    return base64.b64decode("".join(text.split()), validate=True)


def _text_body(text: str, charset: str | None) -> bytes:
    """Desfaz a decodificação do Charles: charset declarado ou, na falta dele, ISO-8859-1."""
    for codec in (charset, "iso-8859-1"):
        try:
            if codec:
                return text.encode(codec)
        except (LookupError, UnicodeEncodeError):
            pass
    return text.encode("utf-8", "surrogatepass")


def _header(line: bytes) -> Header:
    colon = line.find(b":", 1)  # a partir de 1: pseudo-cabeçalhos começam com ":"
    if colon < 0:
        raise ValueError(tr("cabeçalho inválido: {line!r}").format(line=line))
    return line[:colon].strip(), line[colon + 1 :].strip()


def _head(raw: bytes) -> tuple[str, list[Header]]:
    """Separa a primeira linha e os cabeçalhos de um cabeçalho HTTP cru."""
    first, *lines = [line for line in raw.splitlines() if line] or [b""]
    return first.decode("utf-8", "surrogateescape"), [_header(line) for line in lines]


def _wire(body: bytes, headers: http.Headers) -> bytes:
    """Corpo como trafegou na rede (o raw_content do mitmproxy).

    O Charles exporta o corpo ora descomprimido, ora ainda comprimido, e a marca "decoded"
    não distingue os dois (zstd sai comprimido e marcado como decodificado). Então vale o
    conteúdo: se descomprime com o Content-Encoding, já é o corpo da rede; senão é o
    conteúdo final e é recomprimido para continuar batendo com o cabeçalho.
    """
    coding = headers.get("content-encoding", "").strip().lower()
    if not body or coding not in _CODINGS:
        return body
    try:
        encoding.decode(body, coding)
        return body
    except ValueError:
        # shortcut: o Content-Length fica como foi gravado, mesmo com o corpo recomprimido
        # aqui; corrigir se sessões abertas passarem a ser reenviadas como resposta.
        return encoding.encode(body, coding)


def _headers(pairs: Sequence[Header]) -> http.Headers:
    # Pseudo-cabeçalhos do HTTP/2 (":authority") não são cabeçalhos para o mitmproxy.
    return http.Headers([pair for pair in pairs if not pair[0].startswith(b":")])


def _version(value: str) -> bytes:
    # O mitmproxy só reconhece HTTP/2 escrito como "HTTP/2.0".
    return b"HTTP/2.0" if value == "HTTP/2" else _bytes(value)


def _flow(entry: _Entry) -> http.HTTPFlow:
    started = entry.started if entry.started is not None else 0.0
    start = entry.request_start if entry.request_start is not None else started
    # shortcut: o mitmproxy exige um endereço de cliente; ("", 0) significa "desconhecido".
    client = connection.Client(
        peername=entry.client or ("", 0), sockname=("", 0), timestamp_start=started
    )
    server = connection.Server(
        address=(entry.host, entry.port),
        peername=(entry.server_ip, entry.port) if entry.server_ip else None,
    )
    flow = http.HTTPFlow(client, server)
    headers = _headers(entry.request_headers)
    flow.request = http.Request(
        host=entry.host,
        port=entry.port,
        method=_bytes(entry.method),
        scheme=_bytes(entry.scheme),
        authority=dict(entry.request_headers).get(b":authority", b""),
        path=_bytes(entry.path),
        http_version=_version(entry.http_version),
        headers=headers,
        content=_wire(entry.request_body, headers),
        trailers=None,
        timestamp_start=start,
        timestamp_end=entry.request_end,
    )
    if entry.response_line is not None:
        version, _, rest = entry.response_line.partition(" ")
        code, _, reason = rest.partition(" ")
        headers = _headers(entry.response_headers)
        response_start = entry.response_start
        if response_start is None:
            response_start = entry.request_end if entry.request_end is not None else start
        flow.response = http.Response(
            http_version=_version(version),
            status_code=int(code),
            reason=_bytes(reason),
            headers=headers,
            content=_wire(entry.response_body, headers),
            trailers=None,
            timestamp_start=response_start,
            timestamp_end=entry.response_end,
        )
    return flow


def _forbid_entity(*_: object) -> None:
    raise ValueError(tr("o XML declara entidades, o que não é aceito"))


def _parse_xml(data: bytes) -> ET.Element:
    """Lê XML sem DTD externo e sem entidades (nada de rede, arquivo local ou expansão)."""
    builder = ET.TreeBuilder()
    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    parser.CharacterDataHandler = builder.data
    parser.EntityDeclHandler = _forbid_entity
    parser.Parse(data, True)
    return builder.close()


# --- Charles: JSON (.chlsj) -----------------------------------------------------------


def _json_message(message: dict[str, Any]) -> tuple[str | None, list[Header], bytes]:
    header = message.get("header") or {}
    headers = [(_bytes(h["name"]), _bytes(h["value"])) for h in header.get("headers") or []]
    body = message.get("body") or {}
    if "encoded" in body:
        content = _base64(body["encoded"])
    else:
        content = _text_body(body.get("text") or "", body.get("charset"))
    return header.get("firstLine"), headers, content


def _json_entry(item: dict[str, Any]) -> _Entry:
    times = item.get("times") or {}
    _, request_headers, request_body = _json_message(item["request"])
    response_line, response_headers, response_body = _json_message(item.get("response") or {})
    scheme = item["scheme"]
    client_ip = _ip(item.get("clientAddress"))
    return _Entry(
        method=item["method"],
        scheme=scheme,
        host=item["host"],
        port=item.get("port") or _default_port(scheme),
        path=_target(item.get("path"), item.get("query")),
        http_version=item.get("protocolVersion") or "HTTP/1.1",
        request_headers=request_headers,
        request_body=request_body,
        response_line=response_line,
        response_headers=response_headers,
        response_body=response_body,
        client=(client_ip, item.get("clientPort") or 0) if client_ip else None,
        server_ip=_ip(item.get("remoteAddress")),
        started=_time(times.get("start")),
        request_start=_time(times.get("requestBegin")),
        request_end=_time(times.get("requestComplete")),
        response_start=_time(times.get("responseBegin")),
        response_end=_time(times.get("end")),
    )


def _load_json(path: Path) -> list[_Entry]:
    data = json.loads(path.read_bytes())
    if not isinstance(data, list):
        raise ValueError(tr("esperava uma lista de transações"))
    return [_json_entry(item) for item in data]


# --- Charles: XML (.chlsx, .xml) ------------------------------------------------------


def _xml_message(message: ET.Element | None) -> tuple[str | None, list[Header], bytes]:
    if message is None:
        return None, [], b""
    headers = [
        (_bytes(h.findtext("name", "")), _bytes(h.findtext("value", "")))
        for h in message.iterfind("headers/header")
    ]
    body = message.find("body")
    if body is None:
        content = b""
    elif body.get("encoding") == "base64":
        content = _base64(body.text or "")
    else:
        content = _text_body(body.text or "", message.get("charset"))
    return message.findtext("headers/first-line"), headers, content


def _xml_entry(item: ET.Element) -> _Entry:
    attrs = item.attrib
    _, request_headers, request_body = _xml_message(item.find("request"))
    response_line, response_headers, response_body = _xml_message(item.find("response"))
    scheme = attrs["protocol"]
    client_ip = _ip(attrs.get("clientAddress"))
    return _Entry(
        method=attrs["method"],
        scheme=scheme,
        host=attrs["host"],
        port=int(attrs.get("port") or _default_port(scheme)),
        path=_target(attrs.get("path"), attrs.get("query")),
        http_version=attrs.get("protocolVersion") or "HTTP/1.1",
        request_headers=request_headers,
        request_body=request_body,
        response_line=response_line,
        response_headers=response_headers,
        response_body=response_body,
        client=(client_ip, int(attrs.get("clientPort") or 0)) if client_ip else None,
        server_ip=_ip(attrs.get("remoteAddress")),
        started=_time(attrs.get("startTime")),
        request_start=_time(attrs.get("requestBeginTime")),
        request_end=_time(attrs.get("requestTime")),
        response_start=_time(attrs.get("responseTime")),
        response_end=_time(attrs.get("endTime")),
    )


def _keep_carriage_returns(data: bytes) -> bytes:
    # O Charles grava o corpo cru dentro de CDATA, e todo leitor XML troca "\r\n" por "\n".
    # Como referência de caractere o "\r" sobrevive, e o corpo volta byte a byte.
    return _CDATA.sub(lambda m: m[0].replace(b"\r", b"]]>&#13;<![CDATA["), data)


def _load_xml(path: Path) -> list[_Entry]:
    root = _parse_xml(_keep_carriage_returns(path.read_bytes()))
    if root.tag != "charles-session":
        raise ValueError(tr("não é uma sessão XML do Charles"))
    return [_xml_entry(item) for item in root.iterfind("transaction")]


# --- Charles: HTTP Trace (.trace) -----------------------------------------------------


def _trace_blocks(data: bytes) -> Iterator[dict[str, bytes]]:
    """Blocos "Chave: valor" separados por linha em branco.

    "Chave:<<MARCA" abre um trecho cru que vai até a linha que repete a marca.
    """
    block: dict[str, bytes] = {}
    pos = 0
    while pos < len(data):
        end = data.find(b"\n", pos)
        end = len(data) if end < 0 else end
        line, pos = data[pos:end], end + 1
        if not line.strip():
            if block:
                yield block
            block = {}
            continue
        key, colon, value = line.partition(b":")
        if not colon:
            raise ValueError(tr("linha inválida: {line!r}").format(line=line[:60]))
        if value.startswith(b"<<"):
            closing = b"\n" + value[2:] + b"\n"
            stop = data.index(closing, pos - 1)  # ValueError se o arquivo estiver cortado
            value, pos = data[pos:stop], stop + len(closing)
        else:
            value = value.strip()
        block[key.decode("ascii")] = value
    if block:
        yield block


def _trace_entry(block: dict[str, bytes]) -> _Entry:
    def text(key: str) -> str | None:
        return block[key].decode("utf-8", "surrogateescape") if key in block else None

    scheme = text("Protocol") or "http"
    _, request_headers = _head(block.get("Request-Header", b""))
    response_line, response_headers = None, []
    if "Response-Header" in block:
        response_line, response_headers = _head(block["Response-Header"])
    client_ip = _ip(text("Client-Address"))
    return _Entry(
        method=block["Method"].decode("ascii"),
        scheme=scheme,
        host=block["Host"].decode("utf-8"),
        port=int(text("Port") or _default_port(scheme)),
        path=text("File") or "/",
        http_version=text("Protocol-Version") or "HTTP/1.1",
        request_headers=request_headers,
        request_body=block.get("Request-Body", b""),
        response_line=response_line,
        response_headers=response_headers,
        response_body=block.get("Response-Body", b""),
        client=(client_ip, 0) if client_ip else None,
        server_ip=_ip(text("Remote-Address")),
        started=_time(text("Start-Time")),
        request_start=_time(text("Request-Begin-Time")),
        request_end=_time(text("Request-Time")),
        response_start=_time(text("Response-Time")),
        response_end=_time(text("End-Time")),
    )


def _load_trace(path: Path) -> list[_Entry]:
    blocks = list(_trace_blocks(path.read_bytes()))
    if not blocks or "HTTP-Trace-Version" not in blocks[0]:
        raise ValueError(tr("falta o cabeçalho HTTP-Trace-Version"))
    return [_trace_entry(block) for block in blocks[1:]]


# --- Fiddler (.saz) -------------------------------------------------------------------


def _saz_members(archive: zipfile.ZipFile) -> dict[int, dict[str, bytes]]:
    """Lê raw/N_c.txt, raw/N_s.txt e raw/N_m.xml para a memória; nada é extraído em disco."""
    sessions: dict[int, dict[str, bytes]] = {}
    total = 0
    for info in archive.infolist():
        match = _SAZ_MEMBER.fullmatch(info.filename)
        if not match:
            continue
        total += info.file_size
        if info.file_size > MAX_SAZ_MEMBER_BYTES or total > MAX_SAZ_TOTAL_BYTES:
            raise ValueError(tr("{filename} é grande demais").format(filename=info.filename))
        # O zipfile nunca entrega mais que o file_size declarado, então o limite vale.
        sessions.setdefault(int(match[1]), {})[match[2].lower()] = archive.read(info)
    return sessions


def _dechunk(body: bytes) -> bytes:
    """Remove o enquadramento chunked. ValueError se o corpo não estiver nesse formato."""
    out = bytearray()
    pos = 0
    while True:
        eol = body.index(b"\r\n", pos)
        size = int(body[pos:eol].partition(b";")[0], 16)
        pos = eol + 2
        if size == 0:
            return bytes(out)
        if size < 0 or body[pos + size : pos + size + 2] != b"\r\n":
            raise ValueError(tr("chunk inválido"))
        out += body[pos : pos + size]
        pos += size + 2


def _saz_response(raw: bytes) -> tuple[str | None, list[Header], bytes]:
    if not raw.strip():
        return None, [], b""
    head, _, body = raw.partition(b"\r\n\r\n")
    line, headers = _head(head)
    # O Fiddler guarda o corpo como chegou; o mitmproxy guarda sem o enquadramento chunked.
    transfer = {k.lower(): v.lower() for k, v in headers}.get(b"transfer-encoding", b"")
    if b"chunked" in transfer:
        # Sem enquadramento válido, a sessão já foi decodificada no Fiddler: fica como está.
        with contextlib.suppress(ValueError):
            body = _dechunk(body)
    return line, headers, body


def _saz_entry(parts: dict[str, bytes]) -> _Entry | None:
    head, _, request_body = parts["c"].partition(b"\r\n\r\n")
    line, request_headers = _head(head)
    method, target, version = line.split()
    if method == "CONNECT":
        return None  # túnel: como na captura ao vivo, não vira linha da sessão
    if "://" in target:
        scheme_raw, host_raw, port, path_raw = url_parser.parse(target)
        scheme, host = scheme_raw.decode("ascii"), host_raw.decode("idna")
        path = path_raw.decode("utf-8", "surrogateescape")
    else:
        host_header = {k.lower(): v for k, v in request_headers}[b"host"]
        host, host_port = url_parser.parse_authority(host_header, check=False)
        scheme = "https" if host_port == 443 else "http"
        port, path = host_port or _default_port(scheme), target
    response_line, response_headers, response_body = _saz_response(parts.get("s", b""))
    meta = _parse_xml(parts["m"]) if parts.get("m") else ET.Element("Session")
    timers = meta.find("SessionTimers")
    times = timers.attrib if timers is not None else {}
    flags = {
        flag.get("N", "").lower(): flag.get("V", "")
        for flag in meta.iterfind("SessionFlags/SessionFlag")
    }
    client_ip = flags.get("x-clientip")
    return _Entry(
        method=method,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        http_version=version,
        request_headers=request_headers,
        request_body=request_body,
        response_line=response_line,
        response_headers=response_headers,
        response_body=response_body,
        client=(client_ip, int(flags.get("x-clientport") or 0)) if client_ip else None,
        server_ip=flags.get("x-hostip") or None,
        started=_time(times.get("ClientConnected")),
        request_start=_time(times.get("ClientBeginRequest")),
        request_end=_time(times.get("ClientDoneRequest")),
        response_start=_time(times.get("ServerBeginResponse")),
        response_end=_time(times.get("ServerDoneResponse")),
    )


def _load_saz(path: Path) -> list[_Entry]:
    with zipfile.ZipFile(path) as archive:
        sessions = _saz_members(archive)
    if not sessions:
        raise ValueError(tr("o arquivo não tem sessões em raw/"))
    entries = [_saz_entry(parts) for _, parts in sorted(sessions.items())]
    return [entry for entry in entries if entry is not None]


# --- Charles: nativo (.chls) ----------------------------------------------------------


def _load_chls(path: Path) -> list[_Entry]:
    """O .chls é serialização Java: quem converte é o próprio Charles, se estiver à mão."""
    charles = shutil.which("charles") or os.environ.get("CHARLES_BIN")
    if not charles:
        raise ValueError(_CHLS_HELP)
    with tempfile.TemporaryDirectory() as tmp:
        converted = Path(tmp) / "sessao.chlsj"
        # O Charles grava configuração e perfil na pasta pessoal ao sair; apontando a
        # "home" do Java para a pasta temporária, a do usuário (~/.charles) fica intacta.
        environment = {**os.environ, "JAVA_TOOL_OPTIONS": f"-Duser.home={tmp}"}
        try:
            subprocess.run(
                [charles, "convert", str(path.resolve()), str(converted)],
                check=True,
                capture_output=True,
                timeout=CONVERT_TIMEOUT_S,
                env=environment,
            )
            return _load_json(converted)
        except (OSError, subprocess.SubprocessError) as error:
            raise ValueError(
                tr("o Charles não converteu o arquivo; {CHLS_HELP}").format(CHLS_HELP=_CHLS_HELP)
            ) from error


# --- API ------------------------------------------------------------------------------

_LOADERS: dict[str, Callable[[Path], list[_Entry]]] = {
    ".chlsj": _load_json,
    ".chlsx": _load_xml,
    ".xml": _load_xml,
    ".trace": _load_trace,
    ".saz": _load_saz,
    ".chls": _load_chls,
}
SUFFIXES = frozenset(_LOADERS)


def load(path: Path) -> list[http.HTTPFlow]:
    """Lê uma sessão pelo sufixo do arquivo. Levanta ValueError se não conseguir."""
    loader = _LOADERS.get(path.suffix.lower())
    if loader is None:
        raise ValueError(
            tr("Formato de sessão não suportado: {valor}").format(valor=path.suffix or path.name)
        )
    try:
        return [_flow(entry) for entry in loader(path)]
    except Exception as error:  # arquivo não confiável: nenhuma falha de leitura vaza crua
        raise ValueError(
            tr("Não foi possível ler {name}: {error}").format(name=path.name, error=error)
        ) from error


def _address(address: Address | None) -> str:
    if not address or not address[0]:
        return ""
    return f"{address[0]}:{address[1]}" if address[1] else address[0]


def _ms(start: float | None, end: float | None) -> int | str:
    return "" if start is None or end is None else round((end - start) * 1000)


def _cell(value: str | int) -> str | int:
    # Planilhas executam células que começam com estes caracteres (injeção de fórmula).
    risky = isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r")
    return f"'{value}" if risky else value


def _csv_row(flow: http.HTTPFlow) -> list[str | int]:
    request, response, server = flow.request, flow.response, flow.server_conn
    started = datetime.fromtimestamp(request.timestamp_start).astimezone()
    return [
        request.pretty_url,
        response.status_code if response else "",
        request.method,
        request.http_version,
        response.headers.get("content-type", "") if response else "",
        _address(flow.client_conn.peername),
        _address(server.peername or server.address),
        started.isoformat(timespec="milliseconds"),
        _ms(request.timestamp_start, response.timestamp_end if response else None),
        _ms(request.timestamp_end, response.timestamp_start if response else None),
        len(assemble.assemble_request_head(request)),
        len(request.raw_content or b""),
        len(assemble.assemble_response_head(response)) if response else "",
        len(response.raw_content or b"") if response else "",
    ]


def export_csv(flows: Sequence[http.HTTPFlow], path: Path) -> None:
    """Grava um resumo da sessão: uma linha por flow, com as colunas de CSV_COLUMNS."""
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(CSV_COLUMNS)
        writer.writerows([_cell(value) for value in _csv_row(flow)] for flow in flows)
