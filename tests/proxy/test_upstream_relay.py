"""Relé do proxy externo de ponta a ponta: clientes reais -> relé -> proxies e servidores locais.

O proxy NTLM daqui confere a mensagem tipo 3 com as fórmulas de [MS-NLMP] 3.3.2 escritas à parte
e o hash NT publicado na especificação, sem usar alfandega.core.ntlm.
"""

import asyncio
import base64
import concurrent.futures
import hmac
import http.client
import http.server
import logging
import os
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Coroutine, Iterator
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlsplit

import pytest

from alfandega.proxy.upstream_relay import Relay, Route

# NTOWFv1("Password") publicado em [MS-NLMP] §4.2.2.1.2: o proxy NTLM não depende do nosso MD4.
NT_HASH = bytes.fromhex("a4f49c406510bdcab6824ee7c30fd852")
SERVER_TIME = struct.pack("<Q", 133_500_000_000_000_000)
BASIC = "Basic " + base64.b64encode(b"ana:s3nha").decode()


def av(av_id: int, value: bytes) -> bytes:
    return struct.pack("<HH", av_id, len(value)) + value


TARGET_INFO = (
    av(2, "DOMINIO".encode("utf-16-le"))
    + av(1, "PROXY".encode("utf-16-le"))
    + av(7, SERVER_TIME)
    + av(0, b"")
)


def field(message: bytes, at: int) -> bytes:
    length, _, offset = struct.unpack_from("<HHI", message, at)
    return message[offset : offset + length]


def challenge_message(server_challenge: bytes) -> bytes:
    """Tipo 2 com KEY_EXCH, SIGN e SEAL ligados, como mandam servidores Windows."""
    name = "DOMINIO".encode("utf-16-le")
    flags = 0xE28A8235
    return (
        b"NTLMSSP\x00"
        + struct.pack("<IHHII", 2, len(name), len(name), 48, flags)
        + server_challenge
        + bytes(8)
        + struct.pack("<HHI", len(TARGET_INFO), len(TARGET_INFO), 48 + len(name))
        + name
        + TARGET_INFO
    )


def ntlmv2_is_valid(message: bytes, server_challenge: bytes) -> bool:
    """Confere a tipo 3 pelas fórmulas de [MS-NLMP] 3.3.2 (NTOWFv2, temp, NTProofStr)."""
    user = field(message, 36).decode("utf-16-le")
    domain = field(message, 28).decode("utf-16-le")
    nt_response = field(message, 20)
    proof, temp = nt_response[:16], nt_response[16:]
    response_key = hmac.digest(NT_HASH, (user.upper() + domain).encode("utf-16-le"), "md5")
    return (
        message.startswith(b"NTLMSSP\x00\x03\x00\x00\x00")
        and (user, domain) == ("User", "Domain")
        and temp[:16] == b"\x01\x01" + bytes(6) + SERVER_TIME  # usa o carimbo do servidor
        and temp[24:28] == bytes(4)
        and temp[28:] == TARGET_INFO + bytes(4)
        and hmac.compare_digest(proof, hmac.digest(response_key, server_challenge + temp, "md5"))
    )


def splice(
    client: socket.socket, read_client: Callable[[int], bytes], target: socket.socket
) -> None:
    """Liga dois sockets nos dois sentidos, repassando os meio-fechamentos."""

    def pump(read: Callable[[int], bytes], destination: socket.socket) -> None:
        try:
            while data := read(65536):
                destination.sendall(data)
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    back = threading.Thread(target=pump, args=(target.recv, client), daemon=True)
    back.start()
    pump(read_client, target)
    back.join(timeout=10)
    target.close()


class Origin(http.server.BaseHTTPRequestHandler):
    """Servidor de origem HTTP/1.1 com keep-alive: GET diz o caminho, POST devolve o corpo."""

    protocol_version = "HTTP/1.1"
    targets: ClassVar[list[str]] = []

    def do_GET(self) -> None:
        self.targets.append(self.path)
        self._send(f"origem {urlsplit(self.path).path}".encode())

    def do_POST(self) -> None:
        self.targets.append(self.path)
        self._send(self.rfile.read(int(self.headers["Content-Length"])))

    def _send(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class Proxy(http.server.BaseHTTPRequestHandler):
    """Proxy HTTP mínimo: CONNECT vira túnel; a forma absoluta é repassada à origem."""

    protocol_version = "HTTP/1.1"
    seen: ClassVar[list[tuple[str, str, str | None]]] = []

    def do_CONNECT(self) -> None:
        self._record()
        if not self.authorized():
            return
        host, _, port = self.path.rpartition(":")
        target = socket.create_connection((host.strip("[]"), int(port)), timeout=10)
        self.send_response(200, "Connection established")
        self.end_headers()
        splice(self.connection, self.rfile.read1, target)
        self.close_connection = True

    def forward(self) -> None:
        self._record()
        body = self._body()
        if not self.authorized():
            return
        url = urlsplit(self.path)
        upstream = http.client.HTTPConnection(url.netloc, timeout=10)
        try:
            upstream.request(self.command, url.path, body=body or None)
            reply = upstream.getresponse()
            self.respond(reply.status, reply.read())
        finally:
            upstream.close()

    do_GET = do_POST = forward

    def authorized(self) -> bool:
        return True

    def respond(
        self,
        status: int,
        body: bytes,
        headers: tuple[tuple[str, str], ...] = (),
        *,
        chunked: bool = False,
    ) -> None:
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n")
        else:
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def _record(self) -> None:
        self.seen.append((self.command, self.path, self.headers.get("Proxy-Authorization")))

    def _body(self) -> bytes:
        if self.headers.get("Transfer-Encoding", "").lower() != "chunked":
            return self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = b""
        while size := int(self.rfile.readline().split(b";")[0], 16):
            body += self.rfile.read(size)
            self.rfile.readline()
        while self.rfile.readline() not in (b"\r\n", b""):
            pass
        return body

    def log_message(self, format: str, *args: object) -> None:
        pass


class BasicProxy(Proxy):
    def authorized(self) -> bool:
        if self.headers.get("Proxy-Authorization") == BASIC:
            return True
        self.respond(407, b"negado", (("Proxy-Authenticate", 'Basic realm="teste"'),))
        return False


class NtlmProxy(Proxy):
    """Exige NTLM na conexão: tipo 1 -> 407 com desafio (corpo chunked) -> tipo 3 conferida."""

    outcomes: ClassVar[list[str]] = []
    server_challenge = b""
    authenticated = False

    def authorized(self) -> bool:
        if self.authenticated:
            return True
        scheme, _, token = (self.headers.get("Proxy-Authorization") or "").partition(" ")
        message = base64.b64decode(token) if scheme == "NTLM" else b""
        kind = struct.unpack_from("<I", message, 8)[0] if len(message) >= 12 else 0
        if kind == 1:
            self.server_challenge = os.urandom(8)
            self.challenge(base64.b64encode(challenge_message(self.server_challenge)).decode())
            return False
        if kind == 3 and self.server_challenge:
            self.authenticated = ntlmv2_is_valid(message, self.server_challenge)
            self.outcomes.append("aceita" if self.authenticated else "recusada")
            self.server_challenge = b""
        if not self.authenticated:
            self.respond(407, b"negado", (("Proxy-Authenticate", "NTLM"),))
        return self.authenticated

    def challenge(self, token: str) -> None:
        self.respond(407, b"desafio", (("Proxy-Authenticate", f"NTLM {token}"),), chunked=True)


class NegotiateFirstProxy(NtlmProxy):
    """Lista Negotiate antes e põe o NTLM no meio de outra lista, com vírgula entre aspas."""

    def challenge(self, token: str) -> None:
        headers = (
            ("Proxy-Authenticate", "Negotiate"),
            ("Proxy-Authenticate", f'Basic realm="a, b", NTLM {token}'),
        )
        self.respond(407, b"desafio", headers)


class ClosingNtlmProxy(NtlmProxy):
    """Fecha a conexão logo depois do 407 com o desafio."""

    def challenge(self, token: str) -> None:
        super().challenge(token)
        self.close_connection = True


def receive(connection: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


class Socks(socketserver.BaseRequestHandler):
    """Servidor SOCKS5 que anota o destino pedido e conecta de verdade."""

    credentials: ClassVar[tuple[bytes, bytes] | None] = None
    requested: ClassVar[list[tuple[int, str, int]]] = []

    def handle(self) -> None:
        connection: socket.socket = self.request
        _, count = receive(connection, 2)
        methods = receive(connection, count)
        if self.credentials is None:
            connection.sendall(b"\x05\x00")
        elif 2 not in methods:
            connection.sendall(b"\x05\xff")
            return
        else:
            connection.sendall(b"\x05\x02")
            user = receive(connection, receive(connection, 2)[1])
            password = receive(connection, receive(connection, 1)[0])
            accepted = (user, password) == self.credentials
            connection.sendall(b"\x01\x00" if accepted else b"\x01\x01")
            if not accepted:
                return
        _, _, _, address_type = receive(connection, 4)
        host = receive(connection, receive(connection, 1)[0]).decode()
        port = int.from_bytes(receive(connection, 2), "big")
        self.requested.append((address_type, host, port))
        try:
            target = socket.create_connection((host, port), timeout=10)
        except OSError:
            connection.sendall(b"\x05\x05\x00\x01" + bytes(6))
            return
        connection.sendall(b"\x05\x00\x00\x01" + bytes(6))
        splice(connection, connection.recv, target)


class UntilEof(socketserver.BaseRequestHandler):
    """Lê tudo até o meio-fechamento e só então responde quantos bytes recebeu."""

    def handle(self) -> None:
        size = 0
        while data := self.request.recv(65536):
            size += len(data)
        self.request.sendall(f"recebi {size}".encode())


def quiet_errors(self: socketserver.BaseServer, request: Any, client_address: Any) -> None:
    """O relé às vezes fecha com RST (dados não lidos); só isso não merece rastro na saída."""
    if not isinstance(sys.exc_info()[1], ConnectionError):
        socketserver.BaseServer.handle_error(self, request, client_address)


class _TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    handle_error = quiet_errors


class _HTTPServer(http.server.ThreadingHTTPServer):
    handle_error = quiet_errors


class Lab:
    """Os servidores locais de um teste, todos em portas efêmeras de 127.0.0.1."""

    def __init__(self) -> None:
        self.servers: list[socketserver.BaseServer] = []
        self.sockets: list[socket.socket] = []
        self.clients: list[http.client.HTTPConnection] = []

    def client(
        self, port: int, context: ssl.SSLContext | None = None
    ) -> http.client.HTTPConnection:
        """Cliente HTTP (HTTPS com `context`) falando com o relé; fecha no fim do teste."""
        if context is None:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        else:
            connection = http.client.HTTPSConnection("127.0.0.1", port, timeout=10, context=context)
        self.clients.append(connection)
        return connection

    def tunnel(self, port: int, origin: int) -> http.client.HTTPConnection:
        connection = self.client(port)
        connection.set_tunnel("127.0.0.1", origin)
        return connection

    def start(self, server: socketserver.TCPServer) -> int:
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        self.servers.append(server)
        return server.socket.getsockname()[1]

    def origin(self) -> int:
        Origin.targets = []
        return self.start(_HTTPServer(("127.0.0.1", 0), Origin))

    def tls_origin(self, certificate: tuple[Path, Path]) -> int:
        server = _HTTPServer(("127.0.0.1", 0), Origin)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*certificate)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        return self.start(server)

    def proxy(self, handler: type[Proxy]) -> int:
        handler.seen = []
        if issubclass(handler, NtlmProxy):
            handler.outcomes = []
        return self.start(_HTTPServer(("127.0.0.1", 0), handler))

    def socks(self, credentials: tuple[bytes, bytes] | None = None) -> int:
        Socks.credentials, Socks.requested = credentials, []
        return self.start(_TCPServer(("127.0.0.1", 0), Socks))

    def until_eof(self) -> int:
        return self.start(_TCPServer(("127.0.0.1", 0), UntilEof))

    def silent(self) -> int:
        """Aceita a conexão (no kernel) e nunca responde."""
        listening = socket.create_server(("127.0.0.1", 0))
        self.sockets.append(listening)
        return listening.getsockname()[1]

    def closed_port(self) -> int:
        with socket.create_server(("127.0.0.1", 0)) as listening:
            return listening.getsockname()[1]

    def stop(self) -> None:
        for connection in self.clients:
            connection.close()
        for server in self.servers:
            server.shutdown()
            server.server_close()
        for listening in self.sockets:
            listening.close()


@pytest.fixture
def lab() -> Iterator[Lab]:
    servers = Lab()
    yield servers
    servers.stop()


class Harness:
    """O relé num laço asyncio em outra thread, como o do mitmproxy; o teste fala de fora."""

    def __init__(self, timeout: float = 5.0) -> None:
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.relay = Relay(timeout=timeout)
        self.ports: set[int] = set()

    def call[T](self, function: Callable[[], T]) -> T:
        """Roda uma função comum dentro do laço (call_soon), como o código síncrono do mitmproxy."""
        result: concurrent.futures.Future[T] = concurrent.futures.Future()

        def run() -> None:
            try:
                result.set_result(function())
            except Exception as error:
                result.set_exception(error)

        self.loop.call_soon_threadsafe(run)
        return result.result(timeout=5)

    def run[T](self, coroutine: Coroutine[Any, Any, T]) -> T:
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(timeout=10)

    def listen(self, route: Route) -> int:
        port = self.call(lambda: self.relay.proxy_listener(route))
        self.ports.add(port)
        return port

    def fixed(self, route: Route, host: str, port: int) -> int:
        local = self.call(lambda: self.relay.fixed_listener(route, host, port))
        self.ports.add(local)
        return local

    def close(self) -> None:
        """Fecha o relé e confere que não sobrou porta aberta nem tarefa rodando."""
        self.run(self.relay.close())

        async def leftovers() -> set[asyncio.Task[Any]]:
            current = asyncio.current_task()
            return {task for task in asyncio.all_tasks() if task is not current}

        try:
            assert self.run(leftovers()) == set()
            for port in self.ports:
                with pytest.raises(ConnectionRefusedError):
                    socket.create_connection(("127.0.0.1", port), timeout=2).close()
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(timeout=5)
            self.loop.close()


@pytest.fixture
def relay() -> Iterator[Harness]:
    harness = Harness()
    yield harness
    harness.close()


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    folder = tmp_path_factory.mktemp("tls")
    cert, key = folder / "cert.pem", folder / "key.pem"
    subprocess.run(
        [
            *("openssl", "req", "-x509", "-newkey", "ec"),
            *("-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"),
            *("-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost"),
            *("-addext", "subjectAltName=DNS:localhost"),
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def exchange(port: int, data: bytes, *, half_close: bool = False) -> bytes:
    """Manda bytes crus ao relé e lê até ele fechar."""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as connection:
        connection.sendall(data)
        if half_close:
            connection.shutdown(socket.SHUT_WR)
        chunks = []
        while chunk := connection.recv(65536):
            chunks.append(chunk)
    return b"".join(chunks)


def status_and_text(reply: bytes) -> tuple[int, str]:
    head, _, body = reply.partition(b"\r\n\r\n")
    return int(head.split()[1]), body.decode()


def connect_request(port: int, host: str = "127.0.0.1") -> bytes:
    return f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode()


def get_request(origin: int, path: str, *, close: bool = True) -> bytes:
    connection = "Connection: close\r\n" if close else ""
    host = f"127.0.0.1:{origin}"
    return f"GET http://{host}{path} HTTP/1.1\r\nHost: {host}\r\n{connection}\r\n".encode()


def fetch(connection: http.client.HTTPConnection, path: str, body: bytes | None = None) -> bytes:
    connection.request("POST" if body else "GET", path, body=body)
    response = connection.getresponse()
    assert response.status == 200
    return response.read()


def ntlm_route(port: int, password: str = "Password") -> Route:
    return Route("http", "127.0.0.1", port, "ntlm", "User", password, "Domain")


class DescribeListeners:
    def test_opens_the_port_from_plain_code_running_in_the_loop(
        self, relay: Harness, lab: Lab
    ) -> None:
        origin = lab.origin()

        def open_and_connect() -> tuple[int, socket.socket]:
            port = relay.relay.proxy_listener(Route("direct"))
            # O laço ainda não teve a vez de começar a atender, e a conexão já é aceita.
            return port, socket.create_connection(("127.0.0.1", port), timeout=10)

        port, early = relay.call(open_and_connect)
        relay.ports.add(port)
        with early:
            early.sendall(get_request(origin, "/cedo"))
            assert early.recv(65536).startswith(b"HTTP/1.1 200")

    def test_reuses_the_port_for_the_same_route(self, relay: Harness) -> None:
        socks = Route("socks5", "127.0.0.1", 1080)
        assert relay.listen(Route("direct")) == relay.listen(Route("direct"))
        assert relay.listen(socks) == relay.listen(Route("socks5", "127.0.0.1", 1080))
        assert relay.listen(socks) != relay.listen(Route("direct"))
        fixed = relay.fixed(Route("direct"), "127.0.0.1", 80)
        assert fixed == relay.fixed(Route("direct"), "127.0.0.1", 80)
        assert fixed != relay.fixed(Route("direct"), "127.0.0.1", 81)

    def test_drops_open_tunnels_and_ports_on_close(self, lab: Lab) -> None:
        harness = Harness()
        port = harness.listen(Route("direct"))
        harness.fixed(Route("direct"), "127.0.0.1", lab.until_eof())
        with socket.create_connection(("127.0.0.1", port), timeout=10) as open_tunnel:
            open_tunnel.sendall(connect_request(lab.until_eof()))
            assert open_tunnel.recv(65536).startswith(b"HTTP/1.1 200")
            harness.close()  # confere portas fechadas e nenhuma tarefa sobrando
            assert open_tunnel.recv(65536) == b""

    def test_rejects_incomplete_routes(self) -> None:
        with pytest.raises(ValueError, match="endereço e a porta"):
            Route("http")
        with pytest.raises(ValueError, match="NTLM"):
            Route("socks5", "127.0.0.1", 1080, "ntlm")
        with pytest.raises(ValueError, match="255"):
            Route("socks5", "127.0.0.1", 1080, "basic", "a" * 256)

    def test_keeps_the_password_out_of_the_representation(self) -> None:
        assert "s3nha" not in repr(Route("http", "h", 1, "basic", "ana", "s3nha"))


class DescribeDirect:
    def test_tunnels_a_connect(self, relay: Harness, lab: Lab) -> None:
        origin = lab.origin()
        connection = lab.tunnel(relay.listen(Route("direct")), origin)
        assert fetch(connection, "/a") == b"origem /a"
        assert fetch(connection, "/b") == b"origem /b"
        assert Origin.targets == ["/a", "/b"]

    def test_forwards_absolute_form_unchanged_with_pipelining(
        self, relay: Harness, lab: Lab
    ) -> None:
        origin = lab.origin()
        pipelined = get_request(origin, "/um", close=False) + get_request(origin, "/dois")
        reply = exchange(relay.listen(Route("direct")), pipelined)
        assert reply.count(b"HTTP/1.1 200") == 2
        assert b"origem /um" in reply and b"origem /dois" in reply
        assert Origin.targets == [
            f"http://127.0.0.1:{origin}/um",
            f"http://127.0.0.1:{origin}/dois",
        ]

    def test_carries_large_bodies_both_ways_over_tls(
        self, relay: Harness, lab: Lab, certificate: tuple[Path, Path]
    ) -> None:
        context = ssl.create_default_context(cafile=certificate[0])
        connection = lab.client(relay.listen(Route("direct")), context)
        connection.set_tunnel("localhost", lab.tls_origin(certificate))
        body = os.urandom(6 * 1024 * 1024)
        assert fetch(connection, "/eco", body) == body


@pytest.fixture(params=["direct", "socks5", "http", "basic", "ntlm"])
def any_route(request: pytest.FixtureRequest, lab: Lab) -> Route:
    match request.param:
        case "direct":
            return Route("direct")
        case "socks5":
            return Route(
                "socks5", "127.0.0.1", lab.socks((b"ana", b"s3nha")), "basic", "ana", "s3nha"
            )
        case "http":
            return Route("http", "127.0.0.1", lab.proxy(Proxy))
        case "basic":
            return Route("http", "127.0.0.1", lab.proxy(BasicProxy), "basic", "ana", "s3nha")
        case _:
            return ntlm_route(lab.proxy(NtlmProxy))


class DescribeEveryRoute:
    def test_tunnels_and_half_closes(self, relay: Harness, lab: Lab, any_route: Route) -> None:
        payload = b"x" * 300_000
        reply = exchange(
            relay.listen(any_route), connect_request(lab.until_eof()) + payload, half_close=True
        )
        assert reply.startswith(b"HTTP/1.1 200 Connection established\r\n\r\n")
        assert reply.endswith(b"recebi 300000")

    def test_forwards_absolute_form_with_keep_alive(
        self, relay: Harness, lab: Lab, any_route: Route
    ) -> None:
        origin = lab.origin()
        connection = lab.client(relay.listen(any_route))
        assert fetch(connection, f"http://127.0.0.1:{origin}/um") == b"origem /um"
        body = os.urandom(3 * 1024 * 1024)
        assert fetch(connection, f"http://127.0.0.1:{origin}/eco", body) == body
        assert fetch(connection, f"http://127.0.0.1:{origin}/tres") == b"origem /tres"
        assert [urlsplit(target).path for target in Origin.targets] == ["/um", "/eco", "/tres"]

    def test_forwards_a_port(self, relay: Harness, lab: Lab, any_route: Route) -> None:
        origin = lab.origin()
        connection = lab.client(relay.fixed(any_route, "127.0.0.1", origin))
        assert fetch(connection, "/porta") == b"origem /porta"
        assert fetch(connection, "/de-novo") == b"origem /de-novo"


class DescribeHttpProxy:
    def test_adds_basic_to_every_request_on_the_connection(self, relay: Harness, lab: Lab) -> None:
        origin, proxy = lab.origin(), lab.proxy(BasicProxy)
        route = Route("http", "127.0.0.1", proxy, "basic", "ana", "s3nha")
        connection = lab.client(relay.listen(route))
        for path in ("/a", "/b", "/c"):
            fetch(connection, f"http://127.0.0.1:{origin}{path}")
        assert [authorization for _, _, authorization in BasicProxy.seen] == [BASIC] * 3

    def test_sends_connect_with_basic(self, relay: Harness, lab: Lab) -> None:
        origin, proxy = lab.origin(), lab.proxy(BasicProxy)
        route = Route("http", "127.0.0.1", proxy, "basic", "ana", "s3nha")
        fetch(lab.tunnel(relay.listen(route), origin), "/a")
        assert BasicProxy.seen == [("CONNECT", f"127.0.0.1:{origin}", BASIC)]

    def test_replaces_a_stray_proxy_authorization(self, relay: Harness, lab: Lab) -> None:
        origin, proxy = lab.origin(), lab.proxy(BasicProxy)
        route = Route("http", "127.0.0.1", proxy, "basic", "ana", "s3nha")
        request = get_request(origin, "/a").replace(
            b"\r\n\r\n", b"\r\nProxy-Authorization: Basic outra\r\n\r\n"
        )
        assert status_and_text(exchange(relay.listen(route), request))[0] == 200
        assert [authorization for _, _, authorization in BasicProxy.seen] == [BASIC]

    def test_reports_wrong_basic_credentials(
        self, relay: Harness, lab: Lab, caplog: pytest.LogCaptureFixture
    ) -> None:
        origin, proxy = lab.origin(), lab.proxy(BasicProxy)
        route = Route("http", "127.0.0.1", proxy, "basic", "ana", "errada")
        port = relay.listen(route)
        with caplog.at_level(logging.WARNING):
            for request in (connect_request(origin), get_request(origin, "/a")):
                status, text = status_and_text(exchange(port, request))
                assert status == 407 and "recusou o usuário e a senha" in text
        assert "recusou o usuário e a senha" in caplog.text
        assert "errada" not in caplog.text
        assert base64.b64encode(b"ana:errada").decode() not in caplog.text

    def test_reports_that_credentials_are_missing(self, relay: Harness, lab: Lab) -> None:
        origin, port = lab.origin(), relay.listen(Route("http", "127.0.0.1", lab.proxy(BasicProxy)))
        for request in (connect_request(origin), get_request(origin, "/a")):
            status, text = status_and_text(exchange(port, request))
            assert status == 407 and "a rota não tem nenhum" in text


class DescribeNtlm:
    def test_authenticates_a_tunnel_once(
        self, relay: Harness, lab: Lab, certificate: tuple[Path, Path]
    ) -> None:
        proxy = lab.proxy(NtlmProxy)
        context = ssl.create_default_context(cafile=certificate[0])
        connection = lab.client(relay.listen(ntlm_route(proxy)), context)
        connection.set_tunnel("localhost", lab.tls_origin(certificate))
        body = os.urandom(4 * 1024 * 1024)
        assert fetch(connection, "/eco", body) == body
        assert NtlmProxy.outcomes == ["aceita"]
        assert [
            authorization.split()[0] for _, _, authorization in NtlmProxy.seen if authorization
        ] == [
            "NTLM",
            "NTLM",
        ]

    def test_authenticates_the_connection_and_then_just_pipes(
        self, relay: Harness, lab: Lab
    ) -> None:
        origin, proxy = lab.origin(), lab.proxy(NtlmProxy)
        connection = lab.client(relay.listen(ntlm_route(proxy)))
        body = os.urandom(2 * 1024 * 1024)
        assert fetch(connection, f"http://127.0.0.1:{origin}/eco", body) == body
        assert fetch(connection, f"http://127.0.0.1:{origin}/depois") == b"origem /depois"
        assert NtlmProxy.outcomes == ["aceita"]
        assert [authorization is None for _, _, authorization in NtlmProxy.seen] == [
            False,  # tipo 1, com o corpo
            False,  # tipo 3, com o corpo de novo
            True,  # a conexão já está autenticada
        ]
        assert Origin.targets == ["/eco", "/depois"]

    def test_repeats_a_chunked_body(self, relay: Harness, lab: Lab) -> None:
        origin, proxy = lab.origin(), lab.proxy(NtlmProxy)
        host = f"127.0.0.1:{origin}"
        request = (
            f"POST http://{host}/eco HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
            "Transfer-Encoding: chunked\r\n\r\n5;x=1\r\nolá \r\n6\r\nmundo!\r\n0\r\nT: 1\r\n\r\n"
        ).encode()
        reply = exchange(relay.listen(ntlm_route(proxy)), request)
        assert status_and_text(reply) == (200, "olá mundo!")
        assert NtlmProxy.outcomes == ["aceita"]

    def test_finds_ntlm_among_other_schemes(self, relay: Harness, lab: Lab) -> None:
        origin, proxy = lab.origin(), lab.proxy(NegotiateFirstProxy)
        port = relay.listen(ntlm_route(proxy))
        assert fetch(lab.tunnel(port, origin), "/t") == b"origem /t"
        assert status_and_text(exchange(port, get_request(origin, "/a"))) == (200, "origem /a")
        assert NegotiateFirstProxy.outcomes == ["aceita", "aceita"]

    def test_reports_wrong_credentials(self, relay: Harness, lab: Lab) -> None:
        origin, proxy = lab.origin(), lab.proxy(NtlmProxy)
        port = relay.listen(ntlm_route(proxy, password="errada"))
        for request in (connect_request(origin), get_request(origin, "/a")):
            status, text = status_and_text(exchange(port, request))
            assert status == 407 and "recusou o usuário e a senha" in text
        assert NtlmProxy.outcomes == ["recusada", "recusada"]
        assert Origin.targets == []

    def test_fails_clearly_when_the_proxy_closes_after_the_challenge(
        self, relay: Harness, lab: Lab
    ) -> None:
        origin, proxy = lab.origin(), lab.proxy(ClosingNtlmProxy)
        port = relay.listen(ntlm_route(proxy))
        for request in (connect_request(origin), get_request(origin, "/a")):
            status, text = status_and_text(exchange(port, request))
            assert status == 502 and "fechou a conexão" in text

    def test_fails_clearly_when_the_proxy_has_no_ntlm(self, relay: Harness, lab: Lab) -> None:
        origin, proxy = lab.origin(), lab.proxy(BasicProxy)
        status, text = status_and_text(
            exchange(relay.listen(ntlm_route(proxy)), connect_request(origin))
        )
        assert status == 407 and "não oferece autenticação NTLM" in text and "Basic" in text

    def test_refuses_a_body_too_large_to_repeat(self, relay: Harness, lab: Lab) -> None:
        origin, proxy = lab.origin(), lab.proxy(NtlmProxy)
        host = f"127.0.0.1:{origin}"
        request = (
            f"POST http://{host}/eco HTTP/1.1\r\nHost: {host}\r\nContent-Length: 17000000\r\n\r\n"
        )
        status, text = status_and_text(exchange(relay.listen(ntlm_route(proxy)), request.encode()))
        assert status == 413 and "16 MiB" in text
        assert NtlmProxy.seen == []


class DescribeSocks5:
    def test_asks_the_server_to_resolve_the_name(self, relay: Harness, lab: Lab) -> None:
        origin, socks = lab.origin(), lab.socks()
        route = Route("socks5", "127.0.0.1", socks)
        assert fetch(lab.tunnel(relay.listen(route), origin), "/a") == b"origem /a"
        fixed = relay.fixed(route, "localhost", origin)
        assert fetch(lab.client(fixed), "/b") == b"origem /b"
        assert Socks.requested == [(3, "127.0.0.1", origin), (3, "localhost", origin)]

    def test_reports_wrong_and_missing_credentials(self, relay: Harness, lab: Lab) -> None:
        origin, socks = lab.origin(), lab.socks((b"ana", b"s3nha"))
        wrong = Route("socks5", "127.0.0.1", socks, "basic", "ana", "errada")
        status, text = status_and_text(exchange(relay.listen(wrong), connect_request(origin)))
        assert status == 502 and "recusou o usuário e a senha" in text
        missing = Route("socks5", "127.0.0.1", socks)
        status, text = status_and_text(exchange(relay.listen(missing), get_request(origin, "/a")))
        assert status == 502 and "pede usuário e senha" in text

    def test_reports_a_refused_destination(self, relay: Harness, lab: Lab) -> None:
        port = relay.listen(Route("socks5", "127.0.0.1", lab.socks()))
        status, text = status_and_text(exchange(port, connect_request(lab.closed_port())))
        assert status == 502 and "conexão recusada" in text


class DescribeFailures:
    @pytest.mark.parametrize(
        "request_bytes",
        [
            b"isto nao e http\r\n\r\n",
            b"GET /relativo HTTP/1.1\r\nHost: x\r\n\r\n",
            b"GET https://x/ HTTP/1.1\r\nHost: x\r\n\r\n",
            b"CONNECT semporta HTTP/1.1\r\n\r\n",
            b"CONNECT [::1:443 HTTP/1.1\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\nsem dois pontos\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\n dobrado: sim\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\nContent-Length: dez\r\n\r\n",
            b"GET http://x/ HTTP/1.1\r\nX: " + b"a" * 70_000 + b"\r\n\r\n",
        ],
    )
    def test_answers_400_to_malformed_requests(self, relay: Harness, request_bytes: bytes) -> None:
        status, text = status_and_text(exchange(relay.listen(Route("direct")), request_bytes))
        assert status == 400 and text

    def test_answers_502_when_nothing_listens(self, relay: Harness, lab: Lab) -> None:
        closed = lab.closed_port()
        for route, request in [
            (Route("direct"), connect_request(closed)),
            (Route("direct"), get_request(closed, "/a")),
            (Route("http", "127.0.0.1", closed), connect_request(80)),
            (ntlm_route(closed), get_request(80, "/a")),
            (Route("socks5", "127.0.0.1", closed), connect_request(80)),
        ]:
            status, text = status_and_text(exchange(relay.listen(route), request))
            assert status == 502 and f"Não foi possível conectar a 127.0.0.1:{closed}" in text

    def test_gives_up_on_a_hanging_upstream(
        self, lab: Lab, caplog: pytest.LogCaptureFixture
    ) -> None:
        harness = Harness(timeout=0.5)
        try:
            silent, origin = lab.silent(), lab.origin()
            for route, request in [
                (Route("http", "127.0.0.1", silent), connect_request(origin)),
                (ntlm_route(silent), get_request(origin, "/a")),
                (Route("socks5", "127.0.0.1", silent), get_request(origin, "/a")),
            ]:
                started = time.monotonic()
                status, text = status_and_text(exchange(harness.listen(route), request))
                assert status == 504 and "não respondeu em 0.5 s" in text
                assert time.monotonic() - started < 3
            with caplog.at_level(logging.WARNING):
                started = time.monotonic()
                fixed = harness.fixed(Route("socks5", "127.0.0.1", silent), "127.0.0.1", origin)
                assert exchange(fixed, b"") == b""
                assert time.monotonic() - started < 3
            assert "Encaminhamento para 127.0.0.1" in caplog.text
        finally:
            harness.close()

    def test_drops_a_client_that_never_sends_the_request(self) -> None:
        harness = Harness(timeout=0.5)
        try:
            with socket.create_connection(
                ("127.0.0.1", harness.listen(Route("direct"))), timeout=5
            ) as idle:
                started = time.monotonic()
                assert idle.recv(1) == b""
                assert time.monotonic() - started < 3
        finally:
            harness.close()
