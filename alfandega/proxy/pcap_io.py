"""Capturas de pacotes: reconstrói as trocas HTTP em texto puro de arquivos pcap e pcapng.

O caminho é contêiner (pcap ou pcapng, reconhecido pelo conteúdo) → enlace → IPv4/IPv6 → TCP
→ remontagem por número de sequência → HTTP/1.x. Quem decide o que é HTTP é o conteúdo, não
a porta; o que não for (TLS e o resto) é ignorado em silêncio. Todo arquivo é tratado como
entrada não confiável.

Fora do escopo: fragmentos de IP (o fluxo para na lacuna que eles deixam), HTTP/2, cabeçalhos
com fim de linha só "\\n", conexões cuja captura começa no meio de um pedido e o bloco de
pacote obsoleto do pcapng (tipo 2).
"""

from __future__ import annotations

import ipaddress
import re
import struct
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple

from mitmproxy import connection, http
from mitmproxy.net.http import url as url_parser
from mitmproxy.net.http.http1 import read

from ..i18n import tr

SUFFIXES = frozenset({".pcap", ".pcapng", ".cap"})
MAX_FILE_BYTES = 512 * 1024 * 1024
"""O arquivo é lido inteiro para a memória; o pico fica em poucas vezes o tamanho dele."""
MAX_STREAM_BYTES = 128 * 1024 * 1024
"""Teto de bytes guardados por sentido de uma conexão; o que passar disso vira lacuna."""

Address = tuple[str, int]
_Endpoint = tuple[bytes, int]
"""Endereço IP cru (4 ou 16 bytes) e porta."""
_Packet = tuple[float, int, memoryview]
"""Instante, tipo de enlace e quadro capturado."""
_Segment = tuple[_Endpoint, _Endpoint, int, int, memoryview]
"""Origem, destino, número de sequência, flags e dados de um segmento TCP."""

# Magia do pcap → (ordem dos bytes, frações de segundo por segundo).
_PCAP_MAGIC: dict[bytes, tuple[str, int]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 10**6),
    b"\xa1\xb2\xc3\xd4": (">", 10**6),
    b"\x4d\x3c\xb2\xa1": ("<", 10**9),
    b"\xa1\xb2\x3c\x4d": (">", 10**9),
}
_MAX_PACKET_BYTES = 262_144  # o maior snaplen que a libpcap aceita; acima disso é lixo

_SECTION = b"\x0a\x0d\x0d\x0a"
_PCAPNG_ORDER = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}
_INTERFACE_BLOCK, _SIMPLE_PACKET, _ENHANCED_PACKET = 1, 3, 6
_IF_TSRESOL, _IF_TSOFFSET = 9, 14

# Tipo de enlace → (posição do EtherType, tamanho do cabeçalho): Ethernet, Linux SLL e SLL2.
_FRAMED: dict[int, tuple[int, int]] = {1: (12, 14), 113: (14, 16), 276: (0, 20)}
_RAW_IP = frozenset({12, 101, 228, 229})
_LOOPBACK = frozenset({0, 108})  # BSD null/loop: 4 bytes de família de endereço antes do IP
_LINKTYPES = _RAW_IP | _LOOPBACK | frozenset(_FRAMED)
_ETHERTYPES_IP = frozenset({0x0800, 0x86DD})
_ETHERTYPES_VLAN = frozenset({0x8100, 0x88A8, 0x9100})

_TCP = 6
_IPV6_FRAGMENT, _IPV6_AUTH = 44, 51
_IPV6_EXTENSIONS = frozenset({0, 43, _IPV6_FRAGMENT, _IPV6_AUTH, 60})
_FIN, _SYN, _ACK = 0x01, 0x02, 0x10
_SEQ_SPACE = 2**32

_UNTIL_CLOSE = -1  # o expected_http_body_size do mitmproxy: corpo vai até a conexão fechar
_METHOD = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")  # um token (RFC 9110, 5.6.2)


# --- Contêineres: pcap e pcapng -------------------------------------------------------


def _read(path: Path) -> memoryview:
    with path.open("rb") as file:
        data = file.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(
            tr("a captura é grande demais (o limite é de {MAX_FILE_BYTES} bytes)").format(
                MAX_FILE_BYTES=MAX_FILE_BYTES
            )
        )
    return memoryview(data)


def _pcap(data: memoryview, order: str, fractions: int) -> Iterator[_Packet]:
    if len(data) < 24:
        raise ValueError(tr("cabeçalho pcap incompleto"))
    linktype = struct.unpack_from(f"{order}I", data, 20)[0] & 0xFFFF
    record = struct.Struct(f"{order}IIII")
    pos = 24
    while pos + record.size <= len(data):
        seconds, fraction, size, _ = record.unpack_from(data, pos)
        if size > _MAX_PACKET_BYTES:
            raise ValueError(tr("pacote de tamanho inválido na posição {pos}").format(pos=pos))
        pos += record.size
        if pos + size > len(data):
            return  # captura cortada no último pacote: vale o que veio antes
        yield seconds + fraction / fractions, linktype, data[pos : pos + size]
        pos += size


class _Interface(NamedTuple):
    linktype: int
    snaplen: int
    ticks: int
    """Unidades de tempo por segundo (if_tsresol)."""
    offset: int
    """Segundos a somar aos instantes (if_tsoffset)."""


def _interface(order: str, body: memoryview) -> _Interface:
    linktype, _, snaplen = struct.unpack_from(f"{order}HHI", body)
    ticks, offset = 10**6, 0
    pos = 8
    while pos + 4 <= len(body):
        code, length = struct.unpack_from(f"{order}HH", body, pos)
        value = body[pos + 4 : pos + 4 + length]
        if code == 0:
            break
        if code == _IF_TSRESOL and len(value) == 1:
            ticks = 2 ** (value[0] & 0x7F) if value[0] & 0x80 else 10 ** value[0]
        elif code == _IF_TSOFFSET and len(value) == 8:
            (offset,) = struct.unpack(f"{order}q", value)
        pos += 4 + (length + 3 & ~3)
    return _Interface(linktype, snaplen, ticks, offset)


def _enhanced_packet(order: str, body: memoryview, interfaces: list[_Interface]) -> _Packet:
    index, high, low, size = struct.unpack_from(f"{order}IIII", body)
    interface = interfaces[index]
    if size > len(body) - 20:
        raise ValueError(tr("pacote maior que o bloco que o contém"))
    moment = ((high << 32) | low) / interface.ticks + interface.offset
    return moment, interface.linktype, body[20 : 20 + size]


def _simple_packet(order: str, body: memoryview, interface: _Interface) -> _Packet:
    """O bloco simples não traz instante: os pacotes dele ficam todos no instante zero."""
    (original,) = struct.unpack_from(f"{order}I", body)
    size = min(original, interface.snaplen or original, len(body) - 4)
    return 0.0, interface.linktype, body[4 : 4 + size]


def _pcapng(data: memoryview) -> Iterator[_Packet]:
    order = ""
    interfaces: list[_Interface] = []
    pos = 0
    while pos + 12 <= len(data) or data[pos : pos + 4] == _SECTION:
        section = data[pos : pos + 4] == _SECTION
        if section:
            order = _PCAPNG_ORDER.get(bytes(data[pos + 8 : pos + 12]), "")
            interfaces = []
            if not order:
                raise ValueError(tr("cabeçalho de seção inválido na posição {pos}").format(pos=pos))
        kind, size = struct.unpack_from(f"{order}II", data, pos)
        if size < 12 or size % 4:
            raise ValueError(tr("bloco de tamanho inválido na posição {pos}").format(pos=pos))
        if pos + size > len(data):
            if section:
                raise ValueError(tr("cabeçalho de seção incompleto"))
            return  # captura cortada no último bloco: vale o que veio antes
        body = data[pos + 8 : pos + size - 4]
        try:
            if struct.unpack_from(f"{order}I", data, pos + size - 4)[0] != size:
                raise ValueError(tr("os dois tamanhos do bloco não batem"))
            if kind == _INTERFACE_BLOCK:
                interfaces.append(_interface(order, body))
            elif kind == _ENHANCED_PACKET:
                yield _enhanced_packet(order, body, interfaces)
            elif kind == _SIMPLE_PACKET:
                yield _simple_packet(order, body, interfaces[0])
        except (struct.error, IndexError, ValueError) as error:
            raise ValueError(
                tr("bloco corrompido na posição {pos}: {error}").format(pos=pos, error=error)
            ) from error
        pos += size


def _packets(data: memoryview) -> Iterator[_Packet]:
    magic = bytes(data[:4])
    if magic in _PCAP_MAGIC:
        return _pcap(data, *_PCAP_MAGIC[magic])
    if magic == _SECTION:
        return _pcapng(data)
    raise ValueError(tr("não é uma captura pcap nem pcapng"))


# --- Enlace, IP e TCP -----------------------------------------------------------------


def _ip_start(linktype: int, frame: memoryview) -> int | None:
    """Posição do pacote IP dentro do quadro; None quando o quadro não carrega IP."""
    if linktype in _RAW_IP:
        return 0
    if linktype in _LOOPBACK:
        return 4  # a família vem na ordem de bytes de quem capturou: quem decide é a versão do IP
    type_at, start = _FRAMED[linktype]
    (ethertype,) = struct.unpack_from("!H", frame, type_at)
    while ethertype in _ETHERTYPES_VLAN:
        (ethertype,) = struct.unpack_from("!H", frame, start + 2)
        start += 4
    return start if ethertype in _ETHERTYPES_IP else None


def _ipv4(packet: memoryview) -> tuple[bytes, bytes, memoryview] | None:
    header = (packet[0] & 0x0F) * 4
    total, _, fragment, _, protocol, _, source, target = struct.unpack_from(
        "!HHHBBH4s4s", packet, 2
    )
    if protocol != _TCP or header < 20 or fragment & 0x3FFF:
        return None  # fragmentos não são remontados: o fluxo TCP para na lacuna que deixam
    # O quadro pode trazer enchimento depois do pacote; tamanho zero é segmentação na placa (TSO).
    end = min(total, len(packet)) if total else len(packet)
    return source, target, packet[header:end]


def _ipv6(packet: memoryview) -> tuple[bytes, bytes, memoryview] | None:
    length, protocol, source, target = struct.unpack_from("!HBx16s16s", packet, 4)
    end = min(40 + length, len(packet)) if length else len(packet)
    pos = 40
    while protocol in _IPV6_EXTENSIONS:
        following, size = struct.unpack_from("!BB", packet, pos)
        if protocol == _IPV6_FRAGMENT:
            if struct.unpack_from("!H", packet, pos + 2)[0] & 0xFFF9:
                return None  # fragmento de verdade (deslocamento ou "mais fragmentos")
            size = 8
        else:
            size = (size + 2) * 4 if protocol == _IPV6_AUTH else (size + 1) * 8
        protocol, pos = following, pos + size
    return (source, target, packet[pos:end]) if protocol == _TCP else None


def _segment(linktype: int, frame: memoryview) -> _Segment | None:
    """O segmento TCP de um quadro; None se o quadro não for TCP sobre IP ou vier cortado."""
    try:
        start = _ip_start(linktype, frame)
        if start is None:
            return None
        packet = frame[start:]
        version = packet[0] >> 4
        found = _ipv4(packet) if version == 4 else _ipv6(packet) if version == 6 else None
        if found is None:
            return None
        source, target, tcp = found
        source_port, target_port, seq, _, flags = struct.unpack_from("!HHIIH", tcp)
    except (struct.error, IndexError):
        return None  # quadro mais curto que os cabeçalhos (snaplen pequeno)
    header = (flags >> 12) * 4
    if header < 20:
        return None
    return (source, source_port), (target, target_port), seq, flags, tcp[header:]


# --- Remontagem do TCP ----------------------------------------------------------------


@dataclass
class _Half:
    """Um sentido de uma conexão: os segmentos como chegaram, ainda fora de ordem."""

    start: int | None = None
    """Sequência do primeiro byte: SYN + 1 ou, sem SYN na captura, a do primeiro pacote."""
    synced: bool = False
    segments: list[tuple[int, float, memoryview]] = field(default_factory=list)
    size: int = 0
    lost: bool = False
    fin: tuple[int, float] | None = None

    def add(self, moment: float, seq: int, flags: int, payload: memoryview) -> None:
        if flags & _SYN:
            seq = (seq + 1) % _SEQ_SPACE
            self.start, self.synced = seq, True
        elif self.start is None:
            self.start = seq
        if len(payload) > MAX_STREAM_BYTES - self.size:
            self.lost = True
        elif len(payload):
            self.segments.append((seq, moment, payload))
            self.size += len(payload)
        if flags & _FIN:
            self.fin = (seq + len(payload), moment)

    def offset(self, seq: int) -> int:
        """Distância com sinal até o começo do fluxo, já contando a volta dos 32 bits."""
        half = _SEQ_SPACE // 2
        return (seq - (self.start or 0) + half) % _SEQ_SPACE - half


@dataclass
class _Connection:
    ends: tuple[_Endpoint, _Endpoint]
    started: float
    halves: tuple[_Half, _Half] = field(default_factory=lambda: (_Half(), _Half()))
    """halves[0] é o sentido ends[0] → ends[1]; halves[1], o inverso."""


@dataclass(frozen=True)
class _Stream:
    """Um sentido remontado: os bytes em ordem e o instante em que cada trecho ficou pronto."""

    data: bytes
    offsets: list[int]
    moments: list[float]
    synced: bool
    """A captura viu o SYN: o fluxo começa no primeiro byte da conexão."""
    complete: bool
    """Não faltou nada até onde a captura foi (sem lacuna e sem estourar o teto)."""
    closed: float | None
    """Instante em que o lado fechou (FIN), se a captura viu."""

    def at(self, position: int) -> float:
        return self.moments[bisect_right(self.offsets, position) - 1]

    def since(self, moment: float) -> int:
        """Posição do primeiro trecho que chegou a partir de `moment` (o fim, se nenhum)."""
        index = bisect_left(self.moments, moment)
        return self.offsets[index] if index < len(self.offsets) else len(self.data)


def _assemble(half: _Half) -> _Stream:
    """Põe os segmentos em ordem, descarta o que se repete e para na primeira lacuna.

    Um trecho só fica pronto quando tudo antes dele chegou; o instante dele é esse, não o
    do pacote que o trouxe.
    """
    ordered = sorted(
        ((half.offset(seq), moment, payload) for seq, moment, payload in half.segments),
        key=lambda segment: segment[0],
    )
    first = 0 if half.synced or not ordered else ordered[0][0]
    end, ready, complete = first, 0.0, not half.lost
    chunks: list[memoryview] = []
    offsets: list[int] = []
    moments: list[float] = []
    for position, moment, payload in ordered:
        if position > end:
            complete = False
            break
        repeated = end - position
        if repeated >= len(payload):
            continue  # retransmissão
        ready = max(ready, moment)
        offsets.append(end - first)
        moments.append(ready)
        chunks.append(payload[repeated:])
        end += len(payload) - repeated
    closed = None
    if half.fin is not None:
        complete = complete and half.offset(half.fin[0]) <= end  # nada faltou antes do FIN
        closed = max(ready, half.fin[1])
    return _Stream(b"".join(chunks), offsets, moments, half.synced, complete, closed)


def _connections(packets: Iterable[_Packet]) -> list[_Connection]:
    """Separa os segmentos TCP por conexão, na ordem em que as conexões aparecem."""
    current: dict[tuple[_Endpoint, _Endpoint], _Connection] = {}
    found: list[_Connection] = []
    foreign: set[int] = set()
    understood = False
    for moment, linktype, frame in packets:
        if linktype not in _LINKTYPES:
            foreign.add(linktype)
            continue
        understood = True
        segment = _segment(linktype, frame)
        if segment is None:
            continue
        source, target, seq, flags, payload = segment
        backwards = source > target
        key = (target, source) if backwards else (source, target)
        item = current.get(key)
        opening = flags & _SYN and not flags & _ACK
        # Um SYN com outra sequência nos mesmos endereços e portas é uma conexão nova.
        following = (seq + 1) % _SEQ_SPACE
        if item is None or (opening and item.halves[backwards].start not in (None, following)):
            item = current[key] = _Connection(key, moment)
            found.append(item)
        item.halves[backwards].add(moment, seq, flags, payload)
    if foreign and not understood:
        raise ValueError(
            tr("tipo de enlace não suportado: {join}").format(
                join=", ".join(map(str, sorted(foreign)))
            )
        )
    return found


# --- HTTP/1.x -------------------------------------------------------------------------
#
# Quem lê a linha inicial e os cabeçalhos é o mitmproxy; aqui cada mensagem ganha o corpo e
# os instantes. A que a captura não tem até o fim fica com timestamp_end None.


def _dechunk(data: bytes, pos: int) -> tuple[bytes, int, bool]:
    """Tira o enquadramento chunked a partir de pos: (corpo, posição seguinte, se veio inteiro).

    ValueError se o que está ali não for chunked.
    """
    body = bytearray()
    while (eol := data.find(b"\r\n", pos)) >= 0:
        size = int(data[pos:eol].partition(b";")[0], 16)
        if size < 0:
            raise ValueError(tr("chunk de tamanho negativo"))
        if size == 0:
            # Depois do último chunk vêm os trailers (descartados) e uma linha em branco.
            end = data.find(b"\r\n\r\n", eol)
            return bytes(body), (len(data) if end < 0 else end + 4), end >= 0
        pos = eol + 2 + size
        body += data[eol + 2 : pos]
        if pos + 2 > len(data):
            break
        if data[pos : pos + 2] != b"\r\n":
            raise ValueError(tr("chunk sem terminador"))
        pos += 2
    return bytes(body), len(data), False


def _body(stream: _Stream, start: int, size: int | None) -> tuple[bytes, int, bool]:
    """Corpo que começa em start: (bytes, posição seguinte, se veio inteiro)."""
    data = stream.data
    if size is None:
        return _dechunk(data, start)
    if size == _UNTIL_CLOSE:
        return data[start:], len(data), stream.complete
    end = start + size
    return data[start:end], min(end, len(data)), end <= len(data)


def _fill(
    message: http.Message, stream: _Stream, start: int, body_start: int, size: int | None
) -> int:
    """Dá à mensagem que começa em start o corpo e os instantes; devolve onde ela acaba."""
    message.raw_content, end, whole = _body(stream, body_start, size)
    message.timestamp_start = stream.at(start)
    if not whole:
        message.timestamp_end = None
    elif size == _UNTIL_CLOSE and stream.closed is not None:
        message.timestamp_end = stream.closed
    else:
        message.timestamp_end = stream.at(end - 1)
    return end


def _head(stream: _Stream, pos: int) -> tuple[list[bytes], int] | None:
    """Linhas do cabeçalho que começa em pos e a posição do corpo; None se ele não fechou."""
    end = stream.data.find(b"\r\n\r\n", pos)
    return None if end < 0 else (stream.data[pos:end].split(b"\r\n"), end + 4)


def _request_head(lines: list[bytes]) -> http.Request:
    """Linha de pedido e cabeçalhos; ValueError se não forem de um pedido HTTP/1.x."""
    request = read.read_request_head(lines)
    # "PRI * HTTP/2.0" (o prefácio do HTTP/2) também tem cara de linha de pedido.
    if not (request.is_http10 or request.is_http11) or not _METHOD.fullmatch(request.data.method):
        raise ValueError(tr("não é um pedido HTTP/1.x"))
    return request


def _response_head(lines: list[bytes]) -> http.Response:
    """Linha de status e cabeçalhos; ValueError se não forem de uma resposta HTTP/1.x."""
    response = read.read_response_head(lines)
    if not (response.is_http10 or response.is_http11) or not 100 <= response.status_code <= 999:
        raise ValueError(tr("não é uma resposta HTTP/1.x"))
    return response


def _requests(stream: _Stream) -> Iterator[http.Request]:
    """Os pedidos de um sentido, em ordem; para no primeiro trecho que não for HTTP/1.x."""
    pos = 0
    while True:
        while stream.data.startswith(b"\r\n", pos):
            pos += 2  # linhas em branco antes de um pedido são toleradas (RFC 9112, 2.2)
        found = _head(stream, pos)
        if found is None:
            return
        lines, body_start = found
        try:
            request = _request_head(lines)
            pos = _fill(request, stream, pos, body_start, read.expected_http_body_size(request))
        except ValueError:
            return
        yield request


def _response(stream: _Stream, pos: int, request: http.Request) -> tuple[http.Response | None, int]:
    """Lê a resposta final que começa em pos, pulando as provisórias (1xx, menos o 101).

    ValueError se o que está ali não for uma resposta HTTP/1.x.
    """
    while (found := _head(stream, pos)) is not None:
        lines, body_start = found
        response = _response_head(lines)
        size = read.expected_http_body_size(request, response)
        end = _fill(response, stream, pos, body_start, size)
        if response.status_code == 101 or response.status_code >= 200:
            return response, end
        pos = end
    return None, len(stream.data)  # o que não fechou até aqui não fecha mais: nada a reler


def _exchanges(
    client: _Stream, server: _Stream
) -> Iterator[tuple[http.Request, http.Response | None]]:
    """Casa cada pedido com a sua resposta, na ordem (keep-alive e pipelining)."""
    pos = -1
    for request in _requests(client):
        if pos < 0:
            # Sem o começo da conexão, o que o servidor mandou antes do primeiro pedido é
            # resto de uma resposta que a captura não viu inteira.
            pos = 0 if server.synced else server.since(request.timestamp_start)
        try:
            response, pos = _response(server, pos, request)
        except ValueError:
            response, pos = None, len(server.data)  # daqui em diante não há o que casar
        # Como na captura ao vivo, o CONNECT não vira linha da sessão; o HTTP em texto puro
        # que passar pelo túnel é lido como o resto da conexão.
        if request.method.upper() != "CONNECT":
            yield request, response
        if response is not None and response.status_code == 101:
            return  # dali em diante a conexão fala outro protocolo (WebSocket, por exemplo)


# --- Flows ----------------------------------------------------------------------------


def _address(end: _Endpoint) -> Address:
    return str(ipaddress.ip_address(end[0])), end[1]


def _target(request: http.Request, server: Address) -> Address:
    """Host e porta do pedido: da URL absoluta, do cabeçalho Host ou, na falta, do destino."""
    if request.data.authority:
        return request.data.host, request.data.port
    try:
        host, port = url_parser.parse_authority(request.headers.get("host", ""), check=True)
    except ValueError:
        return server
    return host, port or 80


def _flow(
    request: http.Request,
    response: http.Response | None,
    client: Address,
    server: Address,
    started: float,
) -> http.HTTPFlow:
    host, port = _target(request, server)
    # Direto em data: os setters de host e port reescreveriam o cabeçalho Host.
    request.data.host, request.data.port = host, port
    request.data.scheme = request.data.scheme or b"http"
    flow = http.HTTPFlow(
        connection.Client(peername=client, sockname=server, timestamp_start=started),
        connection.Server(address=(host, port), peername=server),
    )
    flow.request, flow.response = request, response
    return flow


def _flows(item: _Connection) -> list[http.HTTPFlow]:
    """As trocas HTTP de uma conexão; cliente é o lado cujo fluxo começa com um pedido."""
    streams = [_assemble(half) for half in item.halves]
    for way in (0, 1):
        client, server = _address(item.ends[way]), _address(item.ends[1 - way])
        exchanges = _exchanges(streams[way], streams[1 - way])
        flows = [
            _flow(request, response, client, server, item.started)
            for request, response in exchanges
        ]
        if flows:
            return flows
    return []


# --- API ------------------------------------------------------------------------------


def load(path: Path) -> list[http.HTTPFlow]:
    """Reconstrói as trocas HTTP em texto puro de uma captura.

    Levanta ValueError se não conseguir.
    """
    try:
        flows = [flow for item in _connections(_packets(_read(path))) for flow in _flows(item)]
    except Exception as error:  # arquivo não confiável: nenhuma falha de leitura vaza crua
        raise ValueError(
            tr("Não foi possível ler {name}: {error}").format(name=path.name, error=error)
        ) from error
    return sorted(flows, key=lambda flow: flow.request.timestamp_start)
