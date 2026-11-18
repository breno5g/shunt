"""Importação de capturas de pacotes (pcap e pcapng).

Capturar exige root, então quase toda captura aqui é montada quadro a quadro com struct, com
checksums de verdade (o `tcpdump -r` as lê sem reclamar). As duas de tests/data/pcap são de
verdade: saíram do tcpdump num namespace de rede sem privilégios. O oráculo independente é o
Charles 4.6.8, que também importa pcap: com CHARLES_BIN apontando para ele, os últimos testes
conferem que os dois enxergam as mesmas trocas na mesma captura.
"""

import base64
import gzip
import io
import ipaddress
import itertools
import os
import random
import struct
import subprocess
from collections.abc import Callable, Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from mitmproxy import http
from mitmproxy import io as flow_io

from alfandega.proxy import charles_io, pcap_io
from alfandega.proxy.pcap_io import load

CHARLES = os.environ.get("CHARLES_BIN")
DATA = Path(__file__).parent.parent / "data" / "pcap"

Address = tuple[str, int]
Timed = tuple[float, bytes]
"""Instante e pacote IP."""
Summary = tuple[str, str, int | None, bytes, bytes]
"""Método, URL, status, corpo do pedido e corpo da resposta."""

T0 = datetime(2026, 11, 18, 16, 10, tzinfo=UTC).timestamp()
CLIENT: Address = ("192.168.0.7", 51000)
SERVER: Address = ("93.184.216.34", 80)
CLIENT6: Address = ("2001:db8::7", 51000)
SERVER6: Address = ("2001:db8::80", 80)
FIN, SYN, PSH, ACK = 0x01, 0x02, 0x08, 0x10
MAC_A, MAC_B = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
TCP_TIMESTAMPS = bytes.fromhex("0101080a0000000100000002")

PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC"
)
BINARY = (
    bytes(range(256)) + b"\r\n\r\nHTTP/1.1 500 Falso\r\n\r\n0\r\n\r\n" + bytes(range(255, -1, -1))
)
CITY_JSON = '{"cidade":"São Paulo","ok":true}'.encode()
CHUNKED = b"6\r\nol\xc3\xa1, \r\n6;x=1\r\nmundo!\r\n0\r\n\r\n"
TLS_HELLO = bytes.fromhex("16030100c8010000c40303") + bytes(range(190))


# --- Montagem de pacotes --------------------------------------------------------------


def _checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def tcp_segment(
    source: Address,
    target: Address,
    seq: int,
    payload: bytes = b"",
    flags: int = ACK,
    *,
    ack: int = 0,
    options: bytes = b"",
) -> bytes:
    src, dst = (ipaddress.ip_address(end[0]).packed for end in (source, target))
    offset = (20 + len(options)) // 4
    head = struct.pack(
        "!HHIIHHHH",
        source[1],
        target[1],
        seq % 2**32,
        ack % 2**32,
        offset << 12 | flags,
        65535,
        0,
        0,
    )
    size = len(head) + len(options) + len(payload)
    length = struct.pack("!HH", 6, size) if len(src) == 4 else struct.pack("!I3xB", size, 6)
    pseudo = src + dst + length
    checksum = _checksum(pseudo + head + options + payload)
    return head[:16] + struct.pack("!H", checksum) + head[18:] + options + payload


def _extension(kind: int, following: int, fragmented: bool) -> bytes:
    """Cabeçalho de extensão do IPv6 com o menor conteúdo válido."""
    if kind == 44:
        return struct.pack("!BBHI", following, 0, int(fragmented), 99)
    if kind == 51:
        return struct.pack("!BBHII", following, 1, 0, 256, 1)
    return bytes([following, 0]) + bytes(6)


def ip_packet(
    source: str,
    target: str,
    segment: bytes,
    *,
    options: bytes = b"",
    fragmented: bool = False,
    extensions: Sequence[int] = (),
) -> bytes:
    src, dst = ipaddress.ip_address(source), ipaddress.ip_address(target)
    if src.version == 4:
        size = 20 + len(options)
        flags = 0x2000 if fragmented else 0x4000  # "mais fragmentos" ou "não fragmente"
        head = struct.pack(
            "!BBHHHBBH4s4s",
            0x40 | size // 4,
            0,
            size + len(segment),
            7,
            flags,
            64,
            6,
            0,
            src.packed,
            dst.packed,
        )
        head += options
        return head[:10] + struct.pack("!H", _checksum(head)) + head[12:] + segment
    chain = [*extensions, 6]
    body = segment
    for kind, following in reversed(list(itertools.pairwise(chain))):
        body = _extension(kind, following, fragmented) + body
    return (
        struct.pack("!IHBB16s16s", 6 << 28, len(body), chain[0], 64, src.packed, dst.packed) + body
    )


class Talk:
    """Uma conexão TCP: junta os pacotes IP, cada um com o seu instante (segundos após T0).

    `client` e `server` mandam dados na sequência; `offset` põe o segmento em outra posição
    do fluxo (fora de ordem, retransmissão, lacuna).
    """

    def __init__(
        self,
        client: Address = CLIENT,
        server: Address = SERVER,
        *,
        start: float = 0.0,
        isn: tuple[int, int] = (1000, 5000),
        handshake: bool = True,
        tcp_options: bytes = b"",
        **ip: Any,
    ) -> None:
        self.ends = (client, server)
        self.isn = isn
        self.sent = [0, 0]
        self.tcp_options = tcp_options
        self.ip = ip
        self.packets: list[Timed] = []
        if handshake:
            self._add(0, start, isn[0], b"", SYN)
            self._add(1, start + 0.001, isn[1], b"", SYN | ACK)
            self._add(0, start + 0.002, isn[0] + 1, b"", ACK)

    def _add(self, side: int, at: float, seq: int, payload: bytes, flags: int) -> None:
        source, target = self.ends[side], self.ends[1 - side]
        ack = self.isn[1 - side] + 1 + self.sent[1 - side] if flags & ACK else 0
        segment = tcp_segment(
            source, target, seq, payload, flags, ack=ack, options=self.tcp_options
        )
        self.packets.append((T0 + at, ip_packet(source[0], target[0], segment, **self.ip)))

    def _data(self, side: int, payload: bytes, at: float, offset: int | None, flags: int) -> "Talk":
        if offset is None:
            offset = self.sent[side]
        self.sent[side] = max(self.sent[side], offset + len(payload))
        self._add(side, at, self.isn[side] + 1 + offset, payload, flags)
        return self

    def client(
        self, payload: bytes, at: float, *, offset: int | None = None, flags: int = ACK | PSH
    ) -> "Talk":
        return self._data(0, payload, at, offset, flags)

    def server(
        self, payload: bytes, at: float, *, offset: int | None = None, flags: int = ACK | PSH
    ) -> "Talk":
        return self._data(1, payload, at, offset, flags)

    def close(self, at: float) -> "Talk":
        """O servidor fecha primeiro, o cliente responde."""
        return self.server(b"", at, flags=FIN | ACK).client(b"", at + 0.001, flags=FIN | ACK)


# --- Enlaces --------------------------------------------------------------------------


def _ethertype(packet: bytes) -> int:
    return 0x86DD if packet[:1] and packet[0] >> 4 == 6 else 0x0800


def _family(packet: bytes, ipv6: int) -> int:
    return ipv6 if packet[:1] and packet[0] >> 4 == 6 else 2


def ethernet(packet: bytes, vlans: Sequence[int] = ()) -> bytes:
    tags = b"".join(struct.pack("!HH", tag, 7) for tag in vlans)
    return MAC_B + MAC_A + tags + struct.pack("!H", _ethertype(packet)) + packet


# nome → (tipo de enlace, função que embrulha o pacote IP no quadro)
LINKS: dict[str, tuple[int, Callable[[bytes], bytes]]] = {
    "ethernet": (1, ethernet),
    "vlan": (1, lambda packet: ethernet(packet, [0x8100])),
    "qinq": (1, lambda packet: ethernet(packet, [0x88A8, 0x8100])),
    "padded": (1, lambda packet: ethernet(packet) + bytes(6)),
    "raw": (101, lambda packet: packet),
    "sll": (
        113,
        lambda packet: struct.pack("!HHH8sH", 0, 1, 6, MAC_A, _ethertype(packet)) + packet,
    ),
    "sll2": (
        276,
        lambda packet: struct.pack("!HHIHBB8s", _ethertype(packet), 0, 2, 1, 0, 6, MAC_A) + packet,
    ),
    "null": (0, lambda packet: struct.pack("<I", _family(packet, 30)) + packet),
    "null-be": (0, lambda packet: struct.pack(">I", _family(packet, 28)) + packet),
    "loop": (108, lambda packet: struct.pack(">I", _family(packet, 24)) + packet),
    "wifi": (105, lambda packet: bytes(24) + packet),
    "experimental": (1, lambda packet: MAC_B + MAC_A + b"\x88\xb5" + packet),
}
READABLE_LINKS = [name for name in LINKS if name not in ("wifi", "experimental")]


# --- Contêineres ----------------------------------------------------------------------


def pcap(
    packets: Iterable[Timed],
    *,
    link: str = "ethernet",
    order: str = "<",
    nano: bool = False,
    snaplen: int = 262144,
) -> bytes:
    linktype, frame = LINKS[link]
    scale = 10**9 if nano else 10**6
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    parts = [struct.pack(f"{order}IHHiIII", magic, 2, 4, 0, 0, snaplen, linktype)]
    for at, packet in packets:
        data = frame(packet)
        ticks = round(at * scale)
        kept = data[:snaplen]
        parts += [
            struct.pack(f"{order}IIII", ticks // scale, ticks % scale, len(kept), len(data)),
            kept,
        ]
    return b"".join(parts)


def block(kind: int, body: bytes, order: str = "<") -> bytes:
    body += b"\0" * (-len(body) % 4)
    size = struct.pack(f"{order}I", len(body) + 12)
    return struct.pack(f"{order}I", kind) + size + body + size


def section(order: str = "<") -> bytes:
    return block(0x0A0D0D0A, struct.pack(f"{order}IHHq", 0x1A2B3C4D, 1, 0, -1), order)


def option(code: int, value: bytes, order: str = "<") -> bytes:
    return struct.pack(f"{order}HH", code, len(value)) + value + b"\0" * (-len(value) % 4)


def interface(
    link: str = "ethernet",
    order: str = "<",
    *,
    resolution: int | None = None,
    offset: int | None = None,
    snaplen: int = 262144,
) -> bytes:
    body = struct.pack(f"{order}HHI", LINKS[link][0], 0, snaplen)
    body += option(2, b"eth0", order)
    if resolution is not None:
        body += option(9, bytes([resolution]), order)
    if offset is not None:
        body += option(14, struct.pack(f"{order}q", offset), order)
    return block(1, body + option(0, b"", order), order)


def enhanced(
    at: float,
    packet: bytes,
    *,
    link: str = "ethernet",
    order: str = "<",
    index: int = 0,
    ticks: int = 10**6,
) -> bytes:
    data = LINKS[link][1](packet)
    stamp = round(at * ticks)
    head = struct.pack(
        f"{order}IIIII", index, stamp >> 32, stamp & 0xFFFFFFFF, len(data), len(data)
    )
    padded = data + b"\0" * (-len(data) % 4)
    return block(6, head + padded + option(1, b"comentario", order), order)


def simple_block(packet: bytes, *, link: str = "ethernet", order: str = "<") -> bytes:
    data = LINKS[link][1](packet)
    return block(3, struct.pack(f"{order}I", len(data)) + data, order)


def pcapng(packets: Iterable[Timed], *, link: str = "ethernet", order: str = "<") -> bytes:
    blocks = [enhanced(at, packet, link=link, order=order) for at, packet in packets]
    return section(order) + interface(link, order) + b"".join(blocks)


def merged(*talks: Talk) -> list[Timed]:
    """Os pacotes de várias conexões na ordem em que a captura os veria."""
    return sorted((packet for talk in talks for packet in talk.packets), key=lambda timed: timed[0])


def _write(path: Path, content: bytes) -> Path:
    path.write_bytes(content)
    return path


def capture(
    tmp_path: Path,
    *talks: Talk,
    container: Callable[..., bytes] = pcap,
    name: str = "captura.pcap",
    **options: Any,
) -> Path:
    return _write(tmp_path / name, container(merged(*talks), **options))


# --- Mensagens HTTP -------------------------------------------------------------------


def get(path: str, host: str = "exemplo.test", *headers: str) -> bytes:
    return "\r\n".join([f"GET {path} HTTP/1.1", f"Host: {host}", *headers, "", ""]).encode()


def post(path: str, body: bytes, *headers: str) -> bytes:
    lines = [f"POST {path} HTTP/1.1", "Host: exemplo.test", *headers]
    return "\r\n".join([*lines, f"Content-Length: {len(body)}", "", ""]).encode() + body


def ok(body: bytes, *headers: str) -> bytes:
    lines = ["HTTP/1.1 200 OK", *headers, f"Content-Length: {len(body)}", "", ""]
    return "\r\n".join(lines).encode() + body


def simple(
    client: Address = CLIENT, server: Address = SERVER, *, start: float = 0.0, **options: Any
) -> Talk:
    """Uma conexão do começo ao fim, com um GET e a resposta "hello"."""
    talk = Talk(client, server, start=start, **options)
    talk.client(get("/a?x=1"), start + 0.010).server(ok(b"hello"), start + 0.050)
    return talk.close(start + 0.060)


def saved_states(flows: Sequence[http.HTTPFlow]) -> list[Any]:
    """O estado dos flows depois de passar pelo FlowWriter e pelo FlowReader do mitmproxy."""
    buffer = io.BytesIO()
    writer = flow_io.FlowWriter(buffer)
    for flow in flows:
        writer.add(flow)
    buffer.seek(0)
    return [flow.get_state() for flow in flow_io.FlowReader(buffer).stream()]


def summary(flows: Sequence[http.HTTPFlow]) -> list[Summary]:
    return [
        (
            flow.request.method,
            flow.request.pretty_url,
            flow.response.status_code if flow.response else None,
            flow.request.content or b"",
            (flow.response.content or b"") if flow.response else b"",
        )
        for flow in flows
    ]


HELLO: Summary = ("GET", "http://exemplo.test/a?x=1", 200, b"", b"hello")


def tls(start: float = 30.0) -> Talk:
    """Uma conexão que não é HTTP: o começo de um handshake TLS."""
    talk = Talk(("192.168.0.9", 40000), ("93.184.216.34", 443), start=start)
    return talk.client(TLS_HELLO, start + 0.01).server(TLS_HELLO[::-1], start + 0.02)


def showcase() -> list[Talk]:
    """Uma conexão por caso, cada uma numa porta do cliente; o esperado está em SHOWCASE.

    Só entra aqui o que o Charles 4.6.8 também lê direito: é a captura do teste de oráculo.
    """
    gzipped = gzip.compress(CITY_JSON, mtime=0)
    chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + CHUNKED
    late = ok(b"fora de ordem, mas inteiro")
    ports = iter(range(51001, 51100))

    def talk(start: float, server: Address = SERVER, isn: tuple[int, int] = (1000, 5000)) -> Talk:
        return Talk(("192.168.0.7", next(ports)), server, start=start, isn=isn)

    return [
        talk(0).client(get("/simples"), 0.01).server(ok(b"hello"), 0.05).close(0.06),
        talk(1)
        .client(post("/form", b"usuario=ana"), 1.01)
        .server(b"HTTP/1.1 302 Found\r\nLocation: /painel\r\nContent-Length: 0\r\n\r\n", 1.05)
        .close(1.06),
        talk(2)
        .client(get("/ka/1"), 2.01)
        .server(ok(b"um"), 2.02)
        .client(get("/ka/2"), 2.03)
        .server(ok(b"dois"), 2.04)
        .close(2.06),
        talk(3)
        .client(get("/pipe/1") + get("/pipe/2"), 3.01)
        .server(ok(b"primeiro") + ok(b"segundo"), 3.02)
        .close(3.06),
        talk(4).client(get("/chunked"), 4.01).server(chunked, 4.02).close(4.06),
        talk(5)
        .client(get("/gzip"), 5.01)
        .server(ok(gzipped, "Content-Type: application/json", "Content-Encoding: gzip"), 5.02)
        .close(5.06),
        talk(6)
        .client(post("/bin", BINARY, "Content-Type: application/octet-stream"), 6.01)
        .server(ok(PNG, "Content-Type: image/png"), 6.02)
        .close(6.06),
        talk(7)
        .client(b"GET /fecha HTTP/1.0\r\nHost: exemplo.test\r\n\r\n", 7.01)
        .server(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nat\xc3\xa9 ", 7.02)
        .server(b"fechar", 7.03)
        .close(7.06),
        talk(8)
        .client(b"HEAD /head HTTP/1.1\r\nHost: exemplo.test\r\n\r\n", 8.01)
        .server(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", 8.02)
        .client(b"DELETE /apaga HTTP/1.1\r\nHost: exemplo.test\r\n\r\n", 8.03)
        .server(b"HTTP/1.1 204 No Content\r\n\r\n", 8.04)
        .client(get("/cache", "exemplo.test", 'If-None-Match: "v1"'), 8.05)
        .server(b'HTTP/1.1 304 Not Modified\r\nETag: "v1"\r\n\r\n', 8.06)
        .client(get("/depois"), 8.07)
        .server(ok(b"corpo"), 8.08)
        .close(8.09),
        talk(9)
        .client(
            b"POST /continue HTTP/1.1\r\nHost: exemplo.test\r\nExpect: 100-continue\r\n"
            b"Content-Length: 5\r\n\r\n",
            9.01,
        )
        .server(b"HTTP/1.1 100 Continue\r\n\r\n", 9.02)
        .client(b"dados", 9.03)
        .server(b"HTTP/1.1 201 Created\r\nContent-Length: 6\r\n\r\ncriado", 9.04)
        .close(9.06),
        talk(10).client(get("/sem-resposta"), 10.01),
        talk(11)
        .client(get("/fora-de-ordem"), 11.01)
        .server(late[30:], 11.02, offset=30)
        .server(late[:30], 11.03, offset=0)
        .close(11.06),
        talk(12)
        .client(get("/retransmitido"), 12.01)
        .client(get("/retransmitido"), 12.02, offset=0)
        .server(ok(b"uma vez")[:20], 12.03)
        .server(ok(b"uma vez")[:20], 12.04, offset=0)
        .server(ok(b"uma vez")[10:], 12.05, offset=10)
        .close(12.06),
        talk(13, ("93.184.216.34", 8123))
        .client(get("/outra-porta", "exemplo.test:8123"), 13.01)
        .server(ok(b"8123"), 13.02)
        .close(13.06),
        talk(14, ("93.184.216.34", 8080))
        .client(b"GET /sem-host HTTP/1.0\r\n\r\n", 14.01)
        .server(ok(b"sem host"), 14.02)
        .close(14.06),
        talk(15, ("10.0.0.1", 3128))
        .client(get("http://outro.test:8080/x?y=1", "outro.test:8080"), 15.01)
        .server(ok(b"pelo proxy"), 15.02)
        .close(15.06),
        talk(16, isn=(2**32 - 40, 2**32 - 30))
        .client(get("/volta"), 16.01)
        .server(ok(b"deu a volta"), 16.02)
        .close(16.06),
        talk(17)
        .client(
            b"POST /sobe HTTP/1.1\r\nHost: exemplo.test\r\nTransfer-Encoding: chunked\r\n\r\n"
            + CHUNKED,
            17.01,
        )
        .server(ok(b"subiu"), 17.02)
        .close(17.06),
    ]


SHOWCASE: list[Summary] = [
    ("GET", "http://exemplo.test/simples", 200, b"", b"hello"),
    ("POST", "http://exemplo.test/form", 302, b"usuario=ana", b""),
    ("GET", "http://exemplo.test/ka/1", 200, b"", b"um"),
    ("GET", "http://exemplo.test/ka/2", 200, b"", b"dois"),
    ("GET", "http://exemplo.test/pipe/1", 200, b"", b"primeiro"),
    ("GET", "http://exemplo.test/pipe/2", 200, b"", b"segundo"),
    ("GET", "http://exemplo.test/chunked", 200, b"", "olá, mundo!".encode()),
    ("GET", "http://exemplo.test/gzip", 200, b"", CITY_JSON),
    ("POST", "http://exemplo.test/bin", 200, BINARY, PNG),
    ("GET", "http://exemplo.test/fecha", 200, b"", "até fechar".encode()),
    ("HEAD", "http://exemplo.test/head", 200, b"", b""),
    ("DELETE", "http://exemplo.test/apaga", 204, b"", b""),
    ("GET", "http://exemplo.test/cache", 304, b"", b""),
    ("GET", "http://exemplo.test/depois", 200, b"", b"corpo"),
    ("POST", "http://exemplo.test/continue", 201, b"dados", b"criado"),
    ("GET", "http://exemplo.test/sem-resposta", None, b"", b""),
    ("GET", "http://exemplo.test/fora-de-ordem", 200, b"", b"fora de ordem, mas inteiro"),
    ("GET", "http://exemplo.test/retransmitido", 200, b"", b"uma vez"),
    ("GET", "http://exemplo.test:8123/outra-porta", 200, b"", b"8123"),
    ("GET", "http://93.184.216.34:8080/sem-host", 200, b"", b"sem host"),
    ("GET", "http://outro.test:8080/x?y=1", 200, b"", b"pelo proxy"),
    ("GET", "http://exemplo.test/volta", 200, b"", b"deu a volta"),
    ("POST", "http://exemplo.test/sobe", 200, "olá, mundo!".encode(), b"subiu"),
]

CONTAINERS: dict[str, Callable[[Iterable[Timed]], bytes]] = {
    "pcap": pcap,
    "pcap-big-endian": lambda packets: pcap(packets, order=">"),
    "pcap-nano": lambda packets: pcap(packets, nano=True),
    "pcap-nano-big-endian": lambda packets: pcap(packets, nano=True, order=">"),
    "pcapng": pcapng,
    "pcapng-big-endian": lambda packets: pcapng(packets, order=">"),
}


# --- HTTP -----------------------------------------------------------------------------


class DescribeHttpExchange:
    def test_rebuilds_the_request_and_the_response(self, tmp_path: Path) -> None:
        talk = Talk()
        talk.client(
            b"POST /login?next=%2F HTTP/1.1\r\nHost: exemplo.test\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\n"
            b"usuario=ana",
            0.010,
        )
        talk.server(
            b"HTTP/1.1 302 Found\r\nLocation: /painel\r\nSet-Cookie: a=1; Path=/\r\n"
            b"Set-Cookie: b=2; HttpOnly\r\nContent-Length: 0\r\n\r\n",
            0.050,
        )
        (flow,) = load(capture(tmp_path, talk.close(0.060)))
        request, response = flow.request, flow.response
        assert response is not None
        assert (request.method, request.scheme, request.host, request.port) == (
            "POST",
            "http",
            "exemplo.test",
            80,
        )
        assert (request.path, request.http_version) == ("/login?next=%2F", "HTTP/1.1")
        assert request.pretty_url == "http://exemplo.test/login?next=%2F"
        assert list(request.headers.items(multi=True)) == [
            ("Host", "exemplo.test"),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Content-Length", "11"),
        ]
        assert request.content == b"usuario=ana"
        assert (response.http_version, response.status_code, response.reason) == (
            "HTTP/1.1",
            302,
            "Found",
        )
        assert list(response.headers.items(multi=True)) == [
            ("Location", "/painel"),
            ("Set-Cookie", "a=1; Path=/"),
            ("Set-Cookie", "b=2; HttpOnly"),
            ("Content-Length", "0"),
        ]
        assert response.content == b""

    def test_reads_client_and_server_addresses(self, tmp_path: Path) -> None:
        (flow,) = load(capture(tmp_path, simple()))
        assert flow.client_conn.peername == CLIENT
        assert flow.client_conn.sockname == SERVER
        assert flow.server_conn.address == ("exemplo.test", 80)
        assert flow.server_conn.peername == SERVER

    def test_takes_host_and_port_from_the_host_header(self, tmp_path: Path) -> None:
        talk = Talk().client(get("/", "outro.test:8080"), 0.01).server(ok(b"hello"), 0.05)
        (flow,) = load(capture(tmp_path, talk))
        assert (flow.request.host, flow.request.port) == ("outro.test", 8080)
        assert flow.request.pretty_url == "http://outro.test:8080/"
        assert flow.server_conn.address == ("outro.test", 8080)
        assert flow.server_conn.peername == SERVER
        assert flow.request.authority == ""

    def test_gives_a_host_header_without_port_the_default_port(self, tmp_path: Path) -> None:
        # O Host é a autoridade da URL que o cliente pediu: sem porta, vale a 80 (RFC 9110,
        # 7.2), mesmo que a conexão tenha ido para outra; a porta real fica em peername.
        server = ("93.184.216.34", 8123)
        talk = Talk(server=server).client(get("/a?x=1"), 0.01).server(ok(b"hello"), 0.05)
        (flow,) = load(capture(tmp_path, talk))
        assert (flow.request.host, flow.request.port) == ("exemplo.test", 80)
        assert summary([flow]) == [HELLO]
        assert flow.server_conn.peername == server

    def test_detects_http_by_content_on_any_port(self, tmp_path: Path) -> None:
        server = ("93.184.216.34", 8123)
        talk = Talk(server=server).client(get("/a?x=1", "exemplo.test:8123"), 0.01)
        (flow,) = load(capture(tmp_path, talk.server(ok(b"hello"), 0.05)))
        assert summary([flow]) == [("GET", "http://exemplo.test:8123/a?x=1", 200, b"", b"hello")]
        assert flow.server_conn.peername == server

    @pytest.mark.parametrize(
        "head",
        [
            b"GET /sem-host HTTP/1.0\r\n\r\n",
            b"GET /sem-host HTTP/1.1\r\nHost: \r\n\r\n",
            b"GET /sem-host HTTP/1.1\r\nHost: a b\xff\x00c\r\n\r\n",
            b"GET /sem-host HTTP/1.1\r\nHost: exemplo.test:99999\r\n\r\n",
        ],
    )
    def test_falls_back_to_the_destination_address_without_a_usable_host_header(
        self, tmp_path: Path, head: bytes
    ) -> None:
        server = ("93.184.216.34", 8080)
        talk = Talk(server=server).client(head, 0.01).server(ok(b"hello"), 0.05)
        (flow,) = load(capture(tmp_path, talk))
        assert (flow.request.host, flow.request.port) == server
        assert flow.request.url == "http://93.184.216.34:8080/sem-host"
        assert flow.request.path == "/sem-host"

    def test_reads_an_absolute_url_sent_to_a_proxy(self, tmp_path: Path) -> None:
        proxy = ("10.0.0.1", 3128)
        head = b"GET http://outro.test:8080/x?y=1 HTTP/1.1\r\nHost: ignorado.test\r\n\r\n"
        talk = Talk(server=proxy).client(head, 0.01).server(ok(b"hello"), 0.05)
        (flow,) = load(capture(tmp_path, talk))
        request = flow.request
        assert (request.scheme, request.host, request.port) == ("http", "outro.test", 8080)
        assert request.path == "/x?y=1"
        assert request.url == "http://outro.test:8080/x?y=1"
        assert request.authority == "outro.test:8080"
        assert flow.server_conn.address == ("outro.test", 8080)
        assert flow.server_conn.peername == proxy

    def test_takes_timestamps_from_the_packets(self, tmp_path: Path) -> None:
        request, response = post("/t", b"corpo em dois pedacos"), ok(b"resposta em dois pedacos")
        talk = Talk()
        talk.client(request[:30], 0.010).client(request[30:], 0.020)
        talk.server(response[:25], 0.050).server(response[25:], 0.090)
        (flow,) = load(capture(tmp_path, talk.close(0.100)))
        assert flow.response is not None and flow.response.timestamp_end is not None
        assert flow.client_conn.timestamp_start == pytest.approx(T0, abs=1e-5)
        assert flow.request.timestamp_start == pytest.approx(T0 + 0.010, abs=1e-5)
        assert flow.request.timestamp_end == pytest.approx(T0 + 0.020, abs=1e-5)
        assert flow.response.timestamp_start == pytest.approx(T0 + 0.050, abs=1e-5)
        assert flow.response.timestamp_end == pytest.approx(T0 + 0.090, abs=1e-5)
        total = flow.response.timestamp_end - flow.request.timestamp_start
        assert round(total * 1000) == 80

    def test_pairs_keep_alive_exchanges_in_order(self, tmp_path: Path) -> None:
        talk = Talk()
        talk.client(get("/1"), 0.01).server(ok(b"um"), 0.02)
        talk.client(post("/2", b"dois?"), 0.03).server(ok(b"dois"), 0.04)
        talk.client(get("/3"), 0.05).server(ok(b"tres"), 0.06)
        flows = load(capture(tmp_path, talk.close(0.07)))
        assert summary(flows) == [
            ("GET", "http://exemplo.test/1", 200, b"", b"um"),
            ("POST", "http://exemplo.test/2", 200, b"dois?", b"dois"),
            ("GET", "http://exemplo.test/3", 200, b"", b"tres"),
        ]
        starts = [flow.request.timestamp_start for flow in flows]
        assert starts == pytest.approx([T0 + 0.01, T0 + 0.03, T0 + 0.05], abs=1e-5)

    def test_pairs_pipelined_requests_with_their_responses(self, tmp_path: Path) -> None:
        talk = Talk()
        talk.client(get("/1") + post("/2", b"dois?") + get("/3"), 0.01)
        talk.server(ok(b"um") + ok(b"dois")[:10], 0.02).server(ok(b"dois")[10:] + ok(b"tres"), 0.03)
        flows = load(capture(tmp_path, talk.close(0.04)))
        assert summary(flows) == [
            ("GET", "http://exemplo.test/1", 200, b"", b"um"),
            ("POST", "http://exemplo.test/2", 200, b"dois?", b"dois"),
            ("GET", "http://exemplo.test/3", 200, b"", b"tres"),
        ]

    def test_tolerates_blank_lines_before_a_request(self, tmp_path: Path) -> None:
        talk = Talk().client(post("/1", b"corpo") + b"\r\n", 0.01).server(ok(b"um"), 0.02)
        talk.client(get("/2"), 0.03).server(ok(b"dois"), 0.04)
        flows = load(capture(tmp_path, talk))
        assert [flow.request.path for flow in flows] == ["/1", "/2"]
        assert flows[1].response is not None and flows[1].response.content == b"dois"

    def test_reads_a_body_sent_in_many_segments(self, tmp_path: Path) -> None:
        body = bytes(range(256)) * 40
        request, response = post("/sobe", body), ok(body[::-1])
        talk = Talk()
        for start in range(0, len(request), 1460):
            talk.client(request[start : start + 1460], 0.01 + start / 1e6)
        for start in range(0, len(response), 1460):
            talk.server(response[start : start + 1460], 0.05 + start / 1e6)
        (flow,) = load(capture(tmp_path, talk.close(0.2)))
        assert flow.response is not None
        assert (flow.request.content, flow.response.content) == (body, body[::-1])

    def test_removes_chunked_framing_and_keeps_reading_the_connection(self, tmp_path: Path) -> None:
        head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
        framed = head + b"6\r\nol\xc3\xa1, \r\n6;x=1\r\nmundo!\r\n0\r\nX-Soma: 1\r\n\r\n"
        talk = Talk().client(get("/chunked"), 0.01)
        pieces = [framed[start : start + 7] for start in range(0, len(framed), 7)]
        for number, piece in enumerate(pieces):
            talk.server(piece, 0.02 + number / 1000)
        talk.client(get("/depois"), 0.08).server(ok(b"hello"), 0.09)
        first, second = load(capture(tmp_path, talk.close(0.1)))
        assert first.response is not None and second.response is not None
        assert first.response.content == "olá, mundo!".encode()
        assert first.response.headers["Transfer-Encoding"] == "chunked"
        last = T0 + 0.02 + (len(pieces) - 1) / 1000
        assert first.response.timestamp_end == pytest.approx(last, abs=1e-5)
        assert second.response.content == b"hello"

    def test_removes_chunked_framing_from_a_request_body(self, tmp_path: Path) -> None:
        head = b"POST /sobe HTTP/1.1\r\nHost: exemplo.test\r\nTransfer-Encoding: chunked\r\n\r\n"
        talk = Talk().client(head + CHUNKED, 0.01).server(ok(b"hello"), 0.05)
        (flow,) = load(capture(tmp_path, talk))
        assert flow.request.content == "olá, mundo!".encode()
        assert flow.response is not None and flow.response.content == b"hello"

    def test_keeps_a_compressed_body_as_the_wire_bytes(self, tmp_path: Path) -> None:
        gzipped = gzip.compress(CITY_JSON, mtime=0)
        talk = Talk().client(get("/gzip"), 0.01)
        talk.server(ok(gzipped, "Content-Encoding: gzip"), 0.02)
        size = f"{len(gzipped):x}".encode()
        talk.client(get("/gzip-chunked"), 0.03).server(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
            + size
            + b"\r\n"
            + gzipped
            + b"\r\n0\r\n\r\n",
            0.04,
        )
        for flow in load(capture(tmp_path, talk)):
            assert flow.response is not None
            assert flow.response.headers["Content-Encoding"] == "gzip"
            assert flow.response.raw_content == gzipped
            assert flow.response.content == CITY_JSON

    def test_keeps_binary_bodies_byte_for_byte(self, tmp_path: Path) -> None:
        talk = Talk().client(post("/bin", BINARY), 0.01).server(ok(BINARY[::-1]), 0.05)
        talk.client(get("/png"), 0.06).server(ok(PNG, "Content-Type: image/png"), 0.07)
        binary, png = load(capture(tmp_path, talk))
        assert binary.response is not None and png.response is not None
        assert binary.request.content == BINARY
        assert binary.response.content == BINARY[::-1]
        assert png.response.content == PNG

    def test_reads_a_response_without_length_until_the_connection_closes(
        self, tmp_path: Path
    ) -> None:
        talk = Talk().client(b"GET /fecha HTTP/1.0\r\nHost: exemplo.test\r\n\r\n", 0.01)
        talk.server(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nat\xc3\xa9 ", 0.02)
        talk.server(b"fechar", 0.03).close(0.09)
        (flow,) = load(capture(tmp_path, talk))
        assert flow.response is not None
        assert flow.response.http_version == "HTTP/1.0"
        assert flow.response.content == "até fechar".encode()
        assert flow.response.timestamp_end == pytest.approx(T0 + 0.09, abs=1e-5)

    def test_reads_a_response_without_length_when_the_capture_ends_first(
        self, tmp_path: Path
    ) -> None:
        talk = Talk().client(get("/fecha"), 0.01)
        talk.server(b"HTTP/1.1 200 OK\r\n\r\nsem ", 0.02).server(b"fim", 0.03)
        (flow,) = load(capture(tmp_path, talk))
        assert flow.response is not None
        assert flow.response.content == b"sem fim"
        assert flow.response.timestamp_end == pytest.approx(T0 + 0.03, abs=1e-5)

    def test_gives_no_body_to_head_204_and_304_responses(self, tmp_path: Path) -> None:
        talk = Talk()
        talk.client(b"HEAD /head HTTP/1.1\r\nHost: exemplo.test\r\n\r\n", 0.01)
        talk.server(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", 0.02)
        talk.client(b"DELETE /apaga HTTP/1.1\r\nHost: exemplo.test\r\n\r\n", 0.03)
        talk.server(b"HTTP/1.1 204 No Content\r\n\r\n", 0.04)
        talk.client(get("/cache"), 0.05)
        talk.server(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", 0.06)
        talk.client(get("/depois"), 0.07).server(ok(b"corpo"), 0.08)
        flows = load(capture(tmp_path, talk.close(0.09)))
        assert summary(flows) == [
            ("HEAD", "http://exemplo.test/head", 200, b"", b""),
            ("DELETE", "http://exemplo.test/apaga", 204, b"", b""),
            ("GET", "http://exemplo.test/cache", 304, b"", b""),
            ("GET", "http://exemplo.test/depois", 200, b"", b"corpo"),
        ]

    def test_skips_a_100_continue_before_the_final_response(self, tmp_path: Path) -> None:
        talk = Talk()
        talk.client(
            b"POST /continue HTTP/1.1\r\nHost: exemplo.test\r\nExpect: 100-continue\r\n"
            b"Content-Length: 5\r\n\r\n",
            0.01,
        )
        talk.server(b"HTTP/1.1 100 Continue\r\n\r\n", 0.02).client(b"dados", 0.03)
        talk.server(b"HTTP/1.1 201 Created\r\nContent-Length: 6\r\n\r\ncriado", 0.04)
        talk.client(get("/depois"), 0.05).server(ok(b"hello"), 0.06)
        first, second = load(capture(tmp_path, talk))
        assert summary([first, second]) == [
            ("POST", "http://exemplo.test/continue", 201, b"dados", b"criado"),
            ("GET", "http://exemplo.test/depois", 200, b"", b"hello"),
        ]
        assert first.response is not None
        assert first.request.timestamp_end == pytest.approx(T0 + 0.03, abs=1e-5)
        assert first.response.timestamp_start == pytest.approx(T0 + 0.04, abs=1e-5)

    def test_leaves_the_response_empty_when_the_request_got_none(self, tmp_path: Path) -> None:
        talk = Talk().client(get("/1"), 0.01).server(ok(b"um"), 0.02).client(get("/2"), 0.03)
        answered, unanswered = load(capture(tmp_path, talk))
        assert answered.response is not None
        assert unanswered.response is None
        assert unanswered.request.path == "/2"
        assert unanswered.request.timestamp_end == pytest.approx(T0 + 0.03, abs=1e-5)

    def test_keeps_a_response_cut_by_the_end_of_the_capture_as_unfinished(
        self, tmp_path: Path
    ) -> None:
        talk = Talk().client(get("/grande"), 0.01).server(ok(b"x" * 500)[:100], 0.02)
        (flow,) = load(capture(tmp_path, talk))
        assert flow.response is not None
        assert flow.response.status_code == 200
        assert flow.response.content == b"x" * (100 - len(ok(b"")) - 2)
        assert flow.response.timestamp_end is None

    def test_stops_reading_the_connection_after_a_protocol_upgrade(self, tmp_path: Path) -> None:
        talk = Talk()
        talk.client(get("/ws", "exemplo.test", "Upgrade: websocket", "Connection: Upgrade"), 0.01)
        talk.server(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n", 0.02)
        talk.client(get("/falso"), 0.03).server(ok(b"falso"), 0.04)
        (flow,) = load(capture(tmp_path, talk))
        assert flow.response is not None
        assert (flow.request.path, flow.response.status_code) == ("/ws", 101)
        assert flow.response.content == b""

    def test_leaves_connect_out_and_reads_plain_http_sent_through_the_tunnel(
        self, tmp_path: Path
    ) -> None:
        proxy = ("10.0.0.1", 3128)
        connect = b"CONNECT exemplo.test:443 HTTP/1.1\r\nHost: exemplo.test:443\r\n\r\n"
        established = b"HTTP/1.1 200 Connection Established\r\n\r\n"
        encrypted = Talk(server=proxy).client(connect, 0.01).server(established, 0.02)
        encrypted.client(TLS_HELLO, 0.03).server(TLS_HELLO[::-1], 0.04)
        plain = Talk(("192.168.0.7", 51001), proxy, start=1.0).client(connect, 1.01)
        plain.server(established, 1.02).client(get("/dentro"), 1.03).server(ok(b"tunel"), 1.04)
        refused = Talk(("192.168.0.7", 51002), proxy, start=2.0).client(connect, 2.01)
        refused.server(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n", 2.02
        )
        refused.client(get("http://exemplo.test/depois"), 2.03).server(ok(b"hello"), 2.04)
        flows = load(capture(tmp_path, encrypted, plain, refused))
        assert summary(flows) == [
            ("GET", "http://exemplo.test/dentro", 200, b"", b"tunel"),
            ("GET", "http://exemplo.test/depois", 200, b"", b"hello"),
        ]

    def test_returns_flows_ordered_by_request_start(self, tmp_path: Path) -> None:
        slow = Talk(start=0.0).client(get("/tarde"), 0.50).server(ok(b"b"), 0.60)
        slow.client(get("/mais-tarde"), 0.80).server(ok(b"d"), 0.90)
        fast = Talk(("192.168.0.7", 51001), start=0.1).client(get("/cedo"), 0.20)
        fast.server(ok(b"a"), 0.30).client(get("/meio"), 0.70).server(ok(b"c"), 0.75)
        flows = load(capture(tmp_path, slow, fast))
        assert [flow.request.path for flow in flows] == ["/cedo", "/tarde", "/meio", "/mais-tarde"]

    @pytest.mark.parametrize("container", CONTAINERS)
    def test_loads_every_kind_of_exchange(self, tmp_path: Path, container: str) -> None:
        flows = load(capture(tmp_path, *showcase(), tls(), container=CONTAINERS[container]))
        assert summary(flows) == SHOWCASE

    def test_loaded_flows_survive_the_flow_writer(self, tmp_path: Path) -> None:
        flows = load(capture(tmp_path, *showcase(), tls()))
        assert len(flows) == len(SHOWCASE)
        assert saved_states(flows) == [flow.get_state() for flow in flows]


# --- TCP ------------------------------------------------------------------------------


class DescribeTcpReassembly:
    def test_puts_out_of_order_segments_back_in_sequence(self, tmp_path: Path) -> None:
        response = ok(b"fora de ordem, mas inteiro")
        talk = Talk().client(get("/a?x=1")[10:], 0.010, offset=10)
        talk.client(get("/a?x=1")[:10], 0.011, offset=0)
        talk.server(response[40:], 0.050, offset=40).server(response[:20], 0.060, offset=0)
        talk.server(response[20:40], 0.070, offset=20)
        (flow,) = load(capture(tmp_path, talk.close(0.080)))
        assert flow.response is not None
        assert flow.request.path == "/a?x=1"
        assert flow.response.content == b"fora de ordem, mas inteiro"
        # Cada trecho só conta quando o buraco antes dele fecha.
        assert flow.request.timestamp_start == pytest.approx(T0 + 0.011, abs=1e-5)
        assert flow.response.timestamp_start == pytest.approx(T0 + 0.060, abs=1e-5)
        assert flow.response.timestamp_end == pytest.approx(T0 + 0.070, abs=1e-5)

    def test_ignores_retransmitted_and_overlapping_segments(self, tmp_path: Path) -> None:
        response = ok(b"uma vez so")
        talk = Talk().client(get("/a?x=1"), 0.010).client(get("/a?x=1"), 0.015, offset=0)
        talk.server(response[:20], 0.050).server(response[:20], 0.055, offset=0)
        talk.server(response[:5], 0.056, offset=0).server(response[5:15], 0.057, offset=5)
        talk.server(response[10:], 0.060, offset=10)
        talk.server(b"\0", 0.065, offset=len(response) - 1)  # sonda de keep-alive
        talk.client(get("/2"), 0.070).server(ok(b"dois"), 0.080)
        first, second = load(capture(tmp_path, talk.close(0.090)))
        assert first.response is not None and second.response is not None
        assert first.response.content == b"uma vez so"
        assert first.request.timestamp_end == pytest.approx(T0 + 0.010, abs=1e-5)
        assert first.response.timestamp_start == pytest.approx(T0 + 0.050, abs=1e-5)
        assert second.response.content == b"dois"

    @pytest.mark.parametrize("isn", [(2**32 - 1, 2**32 - 30), (2**32 - 40, 2**32 - 1), (0, 0)])
    def test_follows_the_sequence_number_past_the_wrap(
        self, tmp_path: Path, isn: tuple[int, int]
    ) -> None:
        response = ok(b"deu a volta")
        talk = Talk(isn=isn).client(get("/a?x=1")[:20], 0.010).client(get("/a?x=1")[20:], 0.011)
        talk.server(response[30:], 0.050, offset=30).server(response[:30], 0.060, offset=0)
        flows = load(capture(tmp_path, talk.close(0.070)))
        assert summary(flows) == [("GET", "http://exemplo.test/a?x=1", 200, b"", b"deu a volta")]

    @pytest.mark.parametrize("isn", [(1000, 5000), (2**32 - 1, 2**32 - 1)])
    def test_keeps_the_connection_when_the_syn_is_retransmitted(
        self, tmp_path: Path, isn: tuple[int, int]
    ) -> None:
        talk = Talk(isn=isn).client(get("/a?x=1"), 0.010)
        syn, syn_ack = talk.packets[0][1], talk.packets[1][1]
        talk.packets += [(T0 + 0.020, syn), (T0 + 0.021, syn_ack)]
        talk.server(ok(b"hello"), 0.050)
        assert summary(load(capture(tmp_path, talk))) == [HELLO]

    def test_pairs_by_sequence_even_if_the_capture_clock_runs_backwards(
        self, tmp_path: Path
    ) -> None:
        talk = Talk().client(get("/a?x=1"), 0.050).server(ok(b"hello"), 0.010)
        assert summary(load(_write(tmp_path / "relogio.pcap", pcap(talk.packets)))) == [HELLO]

    def test_reads_a_connection_captured_without_the_handshake(self, tmp_path: Path) -> None:
        talk = Talk(handshake=False, isn=(2**32 - 5, 77)).client(get("/1"), 0.01)
        talk.server(ok(b"um"), 0.02).client(get("/2"), 0.03).server(ok(b"dois"), 0.04)
        flows = load(capture(tmp_path, talk))
        assert summary(flows) == [
            ("GET", "http://exemplo.test/1", 200, b"", b"um"),
            ("GET", "http://exemplo.test/2", 200, b"", b"dois"),
        ]
        assert flows[0].client_conn.peername == CLIENT

    def test_reorders_the_first_segments_of_a_connection_without_handshake(
        self, tmp_path: Path
    ) -> None:
        request, response = get("/a?x=1"), ok(b"hello")
        talk = Talk(handshake=False).client(request[10:], 0.010, offset=10)
        talk.client(request[:10], 0.011, offset=0)
        talk.server(response[10:], 0.050, offset=10).server(response[:10], 0.051, offset=0)
        assert summary(load(capture(tmp_path, talk))) == [HELLO]

    def test_skips_the_tail_of_a_response_whose_request_was_not_captured(
        self, tmp_path: Path
    ) -> None:
        talk = Talk(handshake=False).server(b"resto de um corpo que ninguem pediu", 0.001)
        talk.client(get("/a?x=1"), 0.010).server(ok(b"hello"), 0.050)
        assert summary(load(capture(tmp_path, talk))) == [HELLO]

    def test_pairs_a_response_stamped_at_the_same_instant_as_its_request(
        self, tmp_path: Path
    ) -> None:
        talk = Talk(handshake=False).client(get("/a?x=1"), 0.010).server(ok(b"hello"), 0.010)
        assert summary(load(capture(tmp_path, talk))) == [HELLO]

    def test_ignores_a_connection_captured_from_the_middle_of_a_request(
        self, tmp_path: Path
    ) -> None:
        talk = Talk(handshake=False).client(b"resto de um corpo\r\n\r\n", 0.010)
        talk.server(ok(b"um"), 0.050).client(get("/depois"), 0.060).server(ok(b"dois"), 0.070)
        whole = simple(("192.168.0.7", 51001), start=1.0)
        assert summary(load(capture(tmp_path, talk, whole))) == [HELLO]

    def test_stops_a_response_at_a_gap_instead_of_gluing_what_came_after(
        self, tmp_path: Path
    ) -> None:
        response = ok(b"a" * 100 + b"b" * 100 + b"c" * 100)
        head = len(response) - 300
        talk = Talk().client(get("/1"), 0.01).server(response[: head + 100], 0.02)
        talk.server(response[head + 200 :], 0.03, offset=head + 200)  # o trecho "b" se perdeu
        talk.client(get("/2"), 0.04).server(ok(b"dois"), 0.05)
        cut, lost = load(capture(tmp_path, talk.close(0.06)))
        assert cut.response is not None
        assert cut.response.content == b"a" * 100
        assert cut.response.timestamp_end is None
        assert (lost.request.path, lost.response) == ("/2", None)

    def test_stops_the_requests_at_a_gap(self, tmp_path: Path) -> None:
        second = post("/2", b"x" * 100)
        talk = Talk().client(get("/1"), 0.01).server(ok(b"um"), 0.02)
        talk.client(second[:80], 0.03).client(second[90:], 0.04, offset=len(get("/1")) + 90)
        talk.server(ok(b"dois"), 0.05).client(get("/3"), 0.06, offset=len(get("/1") + second))
        talk.server(ok(b"tres"), 0.07)
        first, cut = load(capture(tmp_path, talk.close(0.08)))
        assert summary([first]) == [("GET", "http://exemplo.test/1", 200, b"", b"um")]
        assert cut.request.path == "/2"
        assert cut.request.content == b"x" * (80 - (len(second) - 100))
        assert cut.request.timestamp_end is None

    @pytest.mark.parametrize("closes", [False, True], ids=["sem-fin", "com-fin"])
    def test_does_not_read_a_close_delimited_body_past_a_gap(
        self, tmp_path: Path, closes: bool
    ) -> None:
        talk = Talk().client(get("/fecha"), 0.01).server(b"HTTP/1.1 200 OK\r\n\r\ncomeco ", 0.02)
        if closes:  # o fim do corpo se perdeu e só o FIN chegou
            talk.server(b"", 0.05, offset=100, flags=FIN | ACK)
        else:
            talk.server(b" fim", 0.04, offset=100)
        (flow,) = load(capture(tmp_path, talk))
        assert flow.response is not None
        assert flow.response.content == b"comeco "
        assert flow.response.timestamp_end is None

    def test_ends_a_close_delimited_body_when_everything_before_the_fin_arrived(
        self, tmp_path: Path
    ) -> None:
        head = b"HTTP/1.1 200 OK\r\n\r\n"
        talk = Talk().client(get("/fecha"), 0.01).server(head + b"at\xc3\xa9 ", 0.02)
        # O FIN vem junto com o fim do corpo, mas o meio só chega depois, retransmitido.
        talk.server(b"char", 0.03, offset=len(head) + 7, flags=FIN | PSH | ACK)
        talk.server(b"fe", 0.04, offset=len(head) + 5)
        (flow,) = load(capture(tmp_path, talk))
        assert flow.response is not None
        assert flow.response.content == "até fechar".encode()
        assert flow.response.timestamp_end == pytest.approx(T0 + 0.04, abs=1e-5)

    def test_separates_two_connections_that_reuse_the_same_ports(self, tmp_path: Path) -> None:
        first = Talk(isn=(1000, 5000)).client(get("/1"), 0.01).server(ok(b"um"), 0.02).close(0.03)
        second = Talk(isn=(900_000, 70), start=1.0).client(get("/2"), 1.01)
        second.server(ok(b"dois"), 1.02).close(1.03)
        assert summary(load(capture(tmp_path, first, second))) == [
            ("GET", "http://exemplo.test/1", 200, b"", b"um"),
            ("GET", "http://exemplo.test/2", 200, b"", b"dois"),
        ]

    def test_honours_tcp_options_and_frame_padding(self, tmp_path: Path) -> None:
        talk = Talk(tcp_options=TCP_TIMESTAMPS).client(get("/a?x=1"), 0.01)
        talk.server(b"HTTP/1.0 200 OK\r\n\r\nhel", 0.02).server(b"lo", 0.03).close(0.04)
        assert summary(load(capture(tmp_path, talk, link="padded"))) == [HELLO]

    def test_treats_packets_cut_by_the_snaplen_as_a_gap(self, tmp_path: Path) -> None:
        talk = Talk().client(get("/1"), 0.01).server(ok(b"x" * 500), 0.02)
        talk.client(get("/2"), 0.03).server(ok(b"dois"), 0.04)
        cut, lost = load(capture(tmp_path, talk, snaplen=54 + 60))
        assert cut.response is not None
        assert cut.response.content == b"x" * (60 - len(ok(b"")) - 2)
        assert cut.response.timestamp_end is None
        assert (lost.request.path, lost.response) == ("/2", None)

    def test_stops_buffering_a_stream_at_the_cap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(pcap_io, "MAX_STREAM_BYTES", 200)
        response = ok(b"x" * 500)
        big = Talk().client(get("/grande"), 0.01)
        for number, start in enumerate(range(0, len(response), 90)):
            big.server(response[start : start + 90], 0.02 + number / 1000)
        big.client(get("/depois"), 0.05).server(ok(b"perdido"), 0.06)
        small = simple(("192.168.0.7", 51001), start=1.0)
        endless = Talk(("192.168.0.7", 51002), start=2.0).client(get("/sem-fim"), 2.01)
        endless.server(b"HTTP/1.1 200 OK\r\n\r\n" + b"y" * 150, 2.02).server(b"y" * 150, 2.03)
        cut, lost, whole, capped = load(capture(tmp_path, big.close(0.07), small, endless))
        assert cut.response is not None and capped.response is not None
        assert cut.response.content == b"x" * (180 - len(ok(b"")) - 2)
        assert cut.response.timestamp_end is None
        assert (lost.request.path, lost.response) == ("/depois", None)
        assert summary([whole]) == [HELLO]
        assert capped.response.content == b"y" * 150
        assert capped.response.timestamp_end is None


# --- Contêineres, enlaces e IP --------------------------------------------------------


class DescribeContainersAndLinks:
    @pytest.mark.parametrize("container", CONTAINERS)
    def test_reads_packets_and_timestamps_from_every_container(
        self, tmp_path: Path, container: str
    ) -> None:
        (flow,) = load(capture(tmp_path, simple(), container=CONTAINERS[container]))
        assert summary([flow]) == [HELLO]
        assert flow.response is not None
        assert flow.request.timestamp_start == pytest.approx(T0 + 0.010, abs=1e-5)
        assert flow.response.timestamp_end == pytest.approx(T0 + 0.050, abs=1e-5)

    @pytest.mark.parametrize(
        "name", ["captura.pcap", "captura.pcapng", "CAPTURA.CAP", "sem-sufixo"]
    )
    def test_recognises_the_container_by_content_not_by_name(
        self, tmp_path: Path, name: str
    ) -> None:
        for container in (pcap, pcapng):
            assert summary(load(capture(tmp_path, simple(), container=container, name=name))) == [
                HELLO
            ]

    def test_declares_the_suffixes_it_reads(self) -> None:
        assert frozenset({".pcap", ".pcapng", ".cap"}) == pcap_io.SUFFIXES

    @pytest.mark.parametrize("link", READABLE_LINKS)
    @pytest.mark.parametrize("ends", [(CLIENT, SERVER), (CLIENT6, SERVER6)], ids=["ipv4", "ipv6"])
    @pytest.mark.parametrize("container", [pcap, pcapng], ids=["pcap", "pcapng"])
    def test_reads_every_link_type_over_ipv4_and_ipv6(
        self,
        tmp_path: Path,
        link: str,
        ends: tuple[Address, Address],
        container: Callable[..., bytes],
    ) -> None:
        (flow,) = load(capture(tmp_path, simple(*ends), container=container, link=link))
        assert summary([flow]) == [HELLO]
        assert (flow.client_conn.peername, flow.server_conn.peername) == ends

    def test_gives_each_pcapng_interface_its_link_type_and_clock(self, tmp_path: Path) -> None:
        talks = [
            simple(("192.168.0.7", 51000), start=0.0),
            simple(("192.168.0.7", 51001), start=1.0),
            simple(("192.168.0.7", 51002), start=2.0),
            simple(("192.168.0.7", 51003), start=3.0),
        ]
        # (enlace, opção if_tsresol, unidades por segundo, if_tsoffset)
        clocks = [
            ("ethernet", None, 10**6, None),
            ("raw", 9, 10**9, None),
            ("sll", 0x80 | 20, 2**20, None),
            ("null", 3, 10**3, int(T0)),
        ]
        content = section()
        for link, resolution, _, offset in clocks:
            content += interface(link, resolution=resolution, offset=offset)
        for at, packet in merged(*talks):
            index = round(at - T0 - 0.03)
            link, _, ticks, offset = clocks[index]
            content += enhanced(at - (offset or 0), packet, link=link, index=index, ticks=ticks)
        flows = load(_write(tmp_path / "interfaces.pcapng", content))
        assert summary(flows) == [HELLO] * 4
        starts = [flow.request.timestamp_start for flow in flows]
        assert starts == pytest.approx([T0 + 0.01, T0 + 1.01, T0 + 2.01, T0 + 3.01], abs=1e-3)

    def test_reads_simple_packet_blocks_and_skips_blocks_it_does_not_know(
        self, tmp_path: Path
    ) -> None:
        content = section() + block(4, bytes(8)) + interface("raw") + block(0xBAD, b"qualquer")
        for _, packet in simple().packets:
            content += simple_block(packet, link="raw") + block(5, bytes(12))
        (flow,) = load(_write(tmp_path / "simples.pcapng", content))
        assert summary([flow]) == [HELLO]
        assert flow.response is not None
        # O bloco simples não traz instante.
        assert (flow.request.timestamp_start, flow.response.timestamp_end) == (0.0, 0.0)

    def test_honours_the_snaplen_in_simple_packet_blocks(self, tmp_path: Path) -> None:
        talk = Talk().client(get("/a?x=1"), 0.01).server(ok(b"x" * 500), 0.02)
        content = section() + interface("raw", snaplen=40 + 61)
        for _, packet in talk.packets:
            content += block(3, struct.pack("<I", len(packet)) + packet[: 40 + 61])
        (flow,) = load(_write(tmp_path / "snaplen.pcapng", content))
        assert flow.response is not None
        assert flow.response.content == b"x" * (61 - len(ok(b"")) - 2)

    def test_starts_over_at_each_pcapng_section(self, tmp_path: Path) -> None:
        first, second = simple(), simple(("192.168.0.7", 51001), start=1.0)
        content = pcapng(first.packets, link="ethernet", order="<")
        content += pcapng(second.packets, link="sll2", order=">")
        assert summary(load(_write(tmp_path / "duas.pcapng", content))) == [HELLO, HELLO]

    def test_honours_ipv4_options_and_ipv6_extension_headers(self, tmp_path: Path) -> None:
        talks = [
            simple(options=bytes([1, 1, 1, 1, 0x94, 4, 0, 0])),
            simple(CLIENT6, SERVER6, start=1.0, extensions=[0, 60, 43, 44, 51, 60]),
        ]
        assert summary(load(capture(tmp_path, *talks))) == [HELLO, HELLO]

    @pytest.mark.parametrize(
        ("ends", "options"),
        [((CLIENT, SERVER), {}), ((CLIENT6, SERVER6), {"extensions": [44]})],
        ids=["ipv4", "ipv6"],
    )
    def test_skips_ip_fragments_without_corrupting_the_stream(
        self, tmp_path: Path, ends: tuple[Address, Address], options: dict[str, Any]
    ) -> None:
        whole, pieces = (
            Talk(*ends, **options),
            Talk(*ends, handshake=False, fragmented=True, **options),
        )
        response = ok(b"a" * 100 + b"b" * 100)
        whole.client(get("/a?x=1"), 0.01).server(response[:-100], 0.02)
        pieces.server(response[-100:], 0.03, offset=len(response) - 100)
        (flow,) = load(capture(tmp_path, whole, pieces))
        assert flow.response is not None
        assert flow.response.content == b"a" * 100
        assert flow.response.timestamp_end is None

    @pytest.mark.parametrize("ends", [(CLIENT, SERVER), (CLIENT6, SERVER6)], ids=["ipv4", "ipv6"])
    def test_ignores_frames_that_are_not_tcp_over_ip(
        self, tmp_path: Path, ends: tuple[Address, Address]
    ) -> None:
        talk = Talk(*ends).client(get("/a?x=1"), 0.01).server(b"HTTP/1.0 200 OK\r\n\r\nhel", 0.02)
        # Um segmento que entraria no meio do corpo se fosse lido como TCP.
        intruder = Talk(*ends, handshake=False).server(b"LIXO", 0.03, offset=talk.sent[1])
        ((at, packet),) = intruder.packets
        protocol_at = 9 if packet[0] >> 4 == 4 else 6
        udp = packet[:protocol_at] + b"\x11" + packet[protocol_at + 1 :]
        content = pcap(talk.packets)
        content += pcap([(at, packet)], link="experimental")[24:]
        content += pcap([(at, udp)])[24:]
        content += pcap(talk.server(b"lo", 0.04).close(0.05).packets[-3:])[24:]
        assert summary(load(_write(tmp_path / "ruido.pcap", content))) == [HELLO]

    @pytest.mark.parametrize("link", ["ethernet", "vlan", "raw", "sll", "sll2", "null"])
    def test_ignores_frames_too_short_for_their_headers(self, tmp_path: Path, link: str) -> None:
        intact = simple().packets[3][1]
        noise: list[Timed] = [
            (T0 + 0.001, b""),
            (T0 + 0.002, b"\x45"),
            (T0 + 0.003, bytes(60)),
            (T0 + 0.004, intact[:19]),
            (T0 + 0.005, intact[:39]),
            (T0 + 0.006, ip_packet(CLIENT[0], SERVER[0], b"\0\x50")),
            (T0 + 0.007, ip_packet(CLIENT6[0], SERVER6[0], b"", extensions=[0, 60])[:50]),
        ]
        content = pcap(sorted([*noise, *simple().packets]), link=link)
        content += struct.pack("<IIII", int(T0), 0, 5, 5) + bytes(5)
        assert summary(load(_write(tmp_path / "curtos.pcap", content))) == [HELLO]


class DescribeStreamsThatAreNotHttp:
    @pytest.mark.parametrize(
        ("client", "server"),
        [
            (TLS_HELLO, TLS_HELLO[::-1]),
            (bytes(range(256)) * 4, bytes(range(255, -1, -1)) * 4),
            (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + bytes(40), bytes(30)),
            (
                b"OPTIONS rtsp://exemplo.test/video RTSP/1.0\r\nCSeq: 1\r\n\r\n",
                b"RTSP/1.0 200 OK\r\n\r\n",
            ),
            (b"EHLO exemplo.test\r\n\r\n", b"220 exemplo.test ESMTP\r\n\r\n"),
            (b"GET / HTTP/1.1\nHost: sem-cr\n\n", b"HTTP/1.1 200 OK\n\n"),
            (b"GET /sem-fim HTTP/1.1\r\nHost: exemplo.test\r\n", b""),
            (b"\r\n\r\n\r\n", b"\r\n\r\n"),
            (b"", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\noi"),
        ],
        ids=[
            "tls",
            "binario",
            "http2",
            "rtsp",
            "smtp",
            "so-lf",
            "pedido-sem-fim",
            "linhas",
            "so-resposta",
        ],
    )
    @pytest.mark.parametrize("port", [80, 443, 8080])
    def test_ignores_the_stream_in_silence(
        self, tmp_path: Path, client: bytes, server: bytes, port: int
    ) -> None:
        other = Talk(("192.168.0.9", 40000), ("93.184.216.34", port), start=0.5)
        other.client(client, 0.51).server(server, 0.52).close(0.53)
        assert load(capture(tmp_path, other)) == []
        assert summary(load(capture(tmp_path, other, simple()))) == [HELLO]

    @pytest.mark.parametrize(
        "response",
        [
            b"ICY 200 OK\r\n\r\n",
            b"HTTP/2.0 200 OK\r\n\r\n",
            b"HTTP/1.1 abc OK\r\n\r\n",
            b"HTTP/1.1 99999 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n",
            # "-6" voltaria a leitura para a linha em branco anterior, para sempre.
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-6\r\nhello\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nsem dois pontos\r\n\r\n",
        ],
    )
    def test_keeps_the_request_when_the_answer_is_not_http(
        self, tmp_path: Path, response: bytes
    ) -> None:
        talk = Talk().client(get("/1"), 0.01).server(response, 0.02)
        talk.client(get("/2"), 0.03).server(ok(b"dois"), 0.04)
        flows = load(capture(tmp_path, talk))
        assert [(flow.request.path, flow.response) for flow in flows] == [
            ("/1", None),
            ("/2", None),
        ]

    @pytest.mark.parametrize(
        "request_head",
        [
            b"GET /2 HTTP/1.1\r\nContent-Length: abc\r\n\r\n",
            b"GET /2 HTTP/1.1\r\nTransfer-Encoding: rot13\r\n\r\n",
            b"GET /2 HTTP/3\r\n\r\n",
            b"GET /2 HTTP/1.1\r\nContent-Length: " + b"9" * 5000 + b"\r\n\r\n",
            b"GET ftp://exemplo.test/2 HTTP/1.1\r\n\r\n",
            b"\x16\x03\x01 nada de http\r\n\r\n",
            b"G\xc3\x89T /2 HTTP/1.1\r\n\r\n",
            b"\x81\x85\x01\x02GET /2 HTTP/1.1\r\n\r\n",
        ],
    )
    def test_stops_at_the_first_request_that_is_not_http(
        self, tmp_path: Path, request_head: bytes
    ) -> None:
        talk = Talk().client(get("/1"), 0.01).server(ok(b"um"), 0.02)
        talk.client(request_head, 0.03).server(ok(b"dois"), 0.04)
        talk.client(get("/3"), 0.05).server(ok(b"tres"), 0.06)
        assert summary(load(capture(tmp_path, talk))) == [
            ("GET", "http://exemplo.test/1", 200, b"", b"um")
        ]


# --- Entrada não confiável ------------------------------------------------------------

SHB = section()
IDB = interface()
EPB = enhanced(T0, simple().packets[0][1])

NOT_A_CAPTURE = "não é uma captura pcap nem pcapng"
BAD_BLOCK = "bloco corrompido na posição"

# (nome, conteúdo, trecho da mensagem de erro)
MALFORMED: list[tuple[str, bytes, str]] = [
    ("vazio.pcap", b"", NOT_A_CAPTURE),
    ("texto.pcap", b"isto nao e uma captura", NOT_A_CAPTURE),
    ("tres-bytes.pcap", b"\xd4\xc3\xb2", NOT_A_CAPTURE),
    ("magia-modificada.pcap", b"\x34\xcd\xb2\xa1" + pcap([])[4:], NOT_A_CAPTURE),
    ("netmon.cap", b"GMBU" + bytes(60), NOT_A_CAPTURE),
    ("so-magia.pcap", b"\xd4\xc3\xb2\xa1", "cabeçalho pcap incompleto"),
    ("cabecalho-cortado.pcap", pcap([])[:23], "cabeçalho pcap incompleto"),
    ("cabecalho-cortado-be.pcap", pcap([], order=">", nano=True)[:20], "cabeçalho pcap incompleto"),
    (
        "pacote-gigante.pcap",
        pcap([]) + struct.pack("<IIII", 1, 0, 0x7FFFFFFF, 0x7FFFFFFF),
        "pacote de tamanho inválido na posição 24",
    ),
    ("lixo-depois.pcap", pcap(simple().packets) + b"\xff" * 64, "pacote de tamanho inválido"),
    ("so-magia.pcapng", SHB[:4], "cabeçalho de seção inválido"),
    ("secao-sem-ordem.pcapng", SHB[:8] + bytes(4) + SHB[12:], "cabeçalho de seção inválido"),
    ("secao-cortada.pcapng", SHB[:20], "cabeçalho de seção incompleto"),
    (
        "secao-nova-cortada.pcapng",
        pcapng(simple().packets) + SHB[:10],
        "cabeçalho de seção inválido",
    ),
    ("bloco-curto.pcapng", SHB + struct.pack("<II", 6, 8) + bytes(8), "bloco de tamanho inválido"),
    (
        "bloco-desalinhado.pcapng",
        SHB + struct.pack("<II", 6, 13) + bytes(16),
        "bloco de tamanho inválido",
    ),
    (
        "tamanhos-diferentes.pcapng",
        SHB + IDB + EPB[:-4] + struct.pack("<I", 16) + EPB,
        "os dois tamanhos do bloco não batem",
    ),
    ("interface-curta.pcapng", SHB + block(1, b"\x01\0") + EPB, BAD_BLOCK),
    ("sem-interface.pcapng", SHB + EPB, BAD_BLOCK),
    (
        "interface-inexistente.pcapng",
        SHB + IDB + enhanced(T0, simple().packets[0][1], index=7),
        BAD_BLOCK,
    ),
    ("simples-sem-interface.pcapng", SHB + simple_block(simple().packets[0][1]), BAD_BLOCK),
    ("pacote-curto.pcapng", SHB + IDB + block(6, bytes(8)), BAD_BLOCK),
    (
        "pacote-maior-que-o-bloco.pcapng",
        SHB + IDB + block(6, struct.pack("<IIIII", 0, 0, 0, 4000, 4000) + bytes(40)),
        "pacote maior que o bloco",
    ),
    ("so-wifi.pcap", pcap(simple().packets, link="wifi"), "tipo de enlace não suportado: 105"),
]


class DescribeUntrustedInput:
    @pytest.mark.parametrize("name", ["falta.pcap", "falta.pcapng", "falta.cap"])
    def test_raises_value_error_for_a_missing_file(self, tmp_path: Path, name: str) -> None:
        with pytest.raises(ValueError, match=name):
            load(tmp_path / name)

    def test_raises_value_error_for_a_directory(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="Não foi possível ler"):
            load(tmp_path)

    @pytest.mark.parametrize(
        ("name", "content", "message"), MALFORMED, ids=[name for name, _, _ in MALFORMED]
    )
    def test_raises_value_error_saying_what_is_wrong_with_the_content(
        self, tmp_path: Path, name: str, content: bytes, message: str
    ) -> None:
        with pytest.raises(ValueError, match=f"Não foi possível ler {name}: .*{message}"):
            load(_write(tmp_path / name, content))

    def test_reads_what_it_can_when_only_some_interfaces_are_supported(
        self, tmp_path: Path
    ) -> None:
        content = section() + interface("wifi") + interface("ethernet")
        for at, packet in simple().packets:
            content += enhanced(at, packet, link="wifi", index=0) + enhanced(at, packet, index=1)
        assert summary(load(_write(tmp_path / "mista.pcapng", content))) == [HELLO]

    @pytest.mark.parametrize("container", [pcap, pcapng], ids=["pcap", "pcapng"])
    def test_refuses_a_file_above_the_size_cap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, container: Callable[..., bytes]
    ) -> None:
        path = capture(tmp_path, simple(), container=container)
        monkeypatch.setattr(pcap_io, "MAX_FILE_BYTES", path.stat().st_size)
        assert summary(load(path)) == [HELLO]
        monkeypatch.setattr(pcap_io, "MAX_FILE_BYTES", path.stat().st_size - 1)
        with pytest.raises(ValueError, match="grande demais"):
            load(path)

    @pytest.mark.parametrize("container", [pcap, pcapng], ids=["pcap", "pcapng"])
    def test_returns_the_complete_exchanges_before_a_cut_in_the_last_packet(
        self, tmp_path: Path, container: Callable[..., bytes]
    ) -> None:
        whole = simple()
        cut = Talk(("192.168.0.7", 51001), start=1.0).client(get("/cortado"), 1.01)
        cut.server(ok(b"x" * 300), 1.02)
        content = container(merged(whole, cut))
        last = len(container(merged(whole, cut)[-1:])) - len(container([]))
        for missing in (1, 3, 4, 8, 150, last - 20, last - 1):
            flows = load(_write(tmp_path / "cortada.pcap", content[:-missing]))
            assert summary(flows) == [HELLO, ("GET", "http://exemplo.test/cortado", None, b"", b"")]

    @pytest.mark.parametrize("container", ["pcap", "pcapng"])
    def test_never_fails_with_anything_but_value_error_wherever_the_file_is_cut(
        self, tmp_path: Path, container: str
    ) -> None:
        content = CONTAINERS[container](merged(*showcase(), tls()))
        found = 0
        for cut in range(0, len(content), 89):
            try:
                found = max(found, len(load(_write(tmp_path / "cortada.pcap", content[:cut]))))
            except ValueError as error:
                assert str(error).startswith("Não foi possível ler cortada.pcap: ")
        assert found == len(SHOWCASE)

    @pytest.mark.parametrize("container", ["pcap", "pcapng"])
    def test_survives_random_corruption(self, tmp_path: Path, container: str) -> None:
        content = CONTAINERS[container](merged(*showcase(), tls()))
        chance = random.Random(20261118)
        for _ in range(40):
            damaged = bytearray(content)
            for _ in range(chance.randint(1, 8)):
                damaged[chance.randrange(len(damaged))] = chance.randrange(256)
            try:
                flows = load(_write(tmp_path / "ruim.pcap", bytes(damaged)))
            except ValueError as error:
                assert str(error).startswith("Não foi possível ler ruim.pcap: ")
                continue
            assert len(saved_states(flows)) == len(flows)

    def test_never_fails_when_the_damage_is_only_inside_the_packets(self, tmp_path: Path) -> None:
        packets = merged(*showcase(), tls())
        content = pcap(packets)
        frames: list[range] = []
        position = 24
        for _, packet in packets:
            size = len(ethernet(packet))
            frames.append(range(position + 16, position + 16 + size))
            position += 16 + size
        chance = random.Random(18112026)
        for _ in range(60):
            damaged = bytearray(content)
            for _ in range(chance.randint(1, 8)):
                damaged[chance.choice(chance.choice(frames))] = chance.randrange(256)
            # Com o contêiner inteiro, o pior que acontece é um fluxo ser ignorado.
            flows = load(_write(tmp_path / "ruim.pcap", bytes(damaged)))
            assert len(saved_states(flows)) == len(flows)

    def test_survives_hostile_values_inside_http(self, tmp_path: Path) -> None:
        talk = Talk()
        talk.client(b"GET /1 HTTP/1.1\r\nHost: " + b"a." * 200 + b"\r\n\r\n", 0.01)
        talk.server(
            b"HTTP/1.1 200 \xff\xfe\r\nX-\xff: \xfe\x00\r\nContent-Length: 1\r\n\r\n1", 0.02
        )
        talk.client(b"GET /2?\xff=\x00 HTTP/1.1\r\nHost: ex\xc3\xa9mplo.test\r\n\r\n", 0.03)
        talk.server(ok(b"2"), 0.04)
        huge = b"Content-Length: " + b"9" * 400
        talk.client(b"POST /3 HTTP/1.1\r\nHost: exemplo.test\r\n" + huge + b"\r\n\r\ncorpo", 0.05)
        flows = load(capture(tmp_path, talk))
        assert [flow.request.path for flow in flows] == ["/1", "/2?\udcff=\x00", "/3"]
        assert flows[2].request.content == b"corpo"
        assert flows[2].request.timestamp_end is None
        assert saved_states(flows) == [flow.get_state() for flow in flows]


# --- Capturas de verdade --------------------------------------------------------------
#
# tests/data/pcap saiu do tcpdump, num namespace de rede sem privilégios (unshare -Urn): um
# http.server local na porta 8123 e o curl como cliente, por 127.0.0.1 e por ::1.
# loopback.pcap veio da interface lo (Ethernet) e cooked.pcap, de "any" (Linux SLL2).

UPLOAD = bytes(range(256)) * 24

# (método, host, caminho, status, corpo do pedido, corpo da resposta)
REAL: list[tuple[str, str, str, int, bytes, bytes]] = [
    ("GET", "127.0.0.1", "/grande", 200, b"", bytes(range(256)) * 48),
    ("GET", "127.0.0.1", "/chunked", 200, b"", b"abcdefghij" * 450),
    ("GET", "127.0.0.1", "/gzip", 200, b"", b"texto comprimido " * 200),
    ("GET", "127.0.0.1", "/vazio", 204, b"", b""),
    ("GET", "127.0.0.1", "/nada", 404, b"", b"nao achei"),
    ("POST", "127.0.0.1", "/sobe", 201, UPLOAD, UPLOAD[::-1]),
    ("HEAD", "127.0.0.1", "/cabeca", 200, b"", b""),
    ("GET", "127.0.0.1", "/fecha", 200, b"", b"ate fechar " * 300),
    ("POST", "127.0.0.1", "/continue", 201, UPLOAD, UPLOAD[::-1]),
    ("GET", "::1", "/grande", 200, b"", bytes(range(256)) * 48),
    ("GET", "::1", "/chunked", 200, b"", b"abcdefghij" * 450),
    ("GET", "127.0.0.1", "/dez", 404, b"", b"nao achei"),
]


@pytest.mark.parametrize("name", ["loopback.pcap", "cooked.pcap"])
class DescribeCaptureMadeByTcpdump:
    def test_rebuilds_every_exchange_with_exact_bodies(self, name: str) -> None:
        flows = load(DATA / name)
        loaded = [
            (
                flow.request.method,
                flow.request.host,
                flow.request.path,
                flow.response.status_code if flow.response else None,
                flow.request.content,
                flow.response.content if flow.response else None,
            )
            for flow in flows
        ]
        assert loaded == REAL
        assert {flow.request.port for flow in flows} == {8123}
        assert [flow.request.http_version for flow in flows] == ["HTTP/1.1"] * 11 + ["HTTP/1.0"]

    def test_reads_addresses_and_timestamps_in_the_order_things_happened(self, name: str) -> None:
        flows = load(DATA / name)
        assert flows[0].server_conn.peername == ("127.0.0.1", 8123)
        assert flows[9].server_conn.peername == ("::1", 8123)
        assert flows[9].client_conn.peername[0] == "::1"
        for flow in flows:
            assert flow.response is not None and flow.response.timestamp_end is not None
            moments = [
                flow.client_conn.timestamp_start,
                flow.request.timestamp_start,
                flow.request.timestamp_end,
                flow.response.timestamp_start,
                flow.response.timestamp_end,
            ]
            assert moments == sorted(moments)
            assert flow.response.timestamp_end - flow.request.timestamp_start < 0.2
        assert saved_states(flows) == [flow.get_state() for flow in flows]


# --- Oráculo: o Charles importa a mesma captura ---------------------------------------


def charles_summary(source: Path, tmp_path: Path) -> list[Summary]:
    converted = tmp_path / "charles.chlsj"
    home = tmp_path / "home"
    home.mkdir()
    # O Charles regrava a configuração na pasta pessoal ao sair: a "home" do Java vai para
    # uma pasta temporária, e a do usuário (~/.charles) fica intacta.
    subprocess.run(
        [str(CHARLES), "convert", str(source), str(converted)],
        check=True,
        capture_output=True,
        timeout=120,
        env={**os.environ, "JAVA_TOOL_OPTIONS": f"-Duser.home={home}"},
    )
    return summary(charles_io.load(converted))


@pytest.mark.skipif(not CHARLES, reason="CHARLES_BIN não definido")
class DescribeAgreementWithCharles:
    """O Charles 4.6.8 só lê pcap clássico, Ethernet sem VLAN, IPv4 sem opções e com SYN.

    Ficam fora da comparação os casos em que ele erra (cada um tem o seu teste acima): corpo
    em 304 com Content-Length, trailers depois de chunked, lacunas (ele preenche com zeros),
    portas reutilizadas e fluxos que não são HTTP (a exportação dele quebra).
    """

    @pytest.mark.parametrize("order", ["<", ">"], ids=["little-endian", "big-endian"])
    def test_charles_sees_the_same_exchanges_in_the_same_capture(
        self, tmp_path: Path, order: str
    ) -> None:
        source = capture(tmp_path, *showcase(), order=order)
        ours = summary(load(source))
        assert len(ours) == len(SHOWCASE)
        assert sorted(charles_summary(source, tmp_path), key=repr) == sorted(ours, key=repr)

    def test_charles_sees_the_same_ipv4_exchanges_in_a_real_capture(self, tmp_path: Path) -> None:
        source = DATA / "loopback.pcap"
        ours = summary([flow for flow in load(source) if flow.request.host != "::1"])
        assert len(ours) == 10
        assert charles_summary(source, tmp_path) == ours
