"""Tráfego real por outros protocolos e modos: WebSocket, SOCKS5, encaminhamento de porta."""

import http.client
import http.server
import socket
import struct
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import ClassVar

import pytest
from google.protobuf import descriptor_pb2
from wsproto import ConnectionType, WSConnection
from wsproto.events import AcceptConnection, CloseConnection, Request, TextMessage

from alfandega.core.amf import amf_tree
from alfandega.core.body_tree import TreeNode
from alfandega.core.location import Location
from alfandega.core.settings import PortForward, Protobuf, ProtobufMapping, Settings
from alfandega.core.settings import Proxy as ProxySettings
from alfandega.proxy.protobuf_view import VIEW_NAME

from .conftest import Proxy, paths, wait, wait_paused


def _free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as server:
        return server.getsockname()[1]


def _connect_when_open(port: int) -> socket.socket:
    """As portas extras sobem de forma assíncrona depois de aplicar as configurações."""

    def attempt() -> socket.socket | None:
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=5)
        except OSError:
            return None

    return wait(attempt)


def _read_until(connection: socket.socket, done: Callable[[bytes], bool]) -> bytes:
    data = b""
    while not done(data):
        chunk = connection.recv(65536)
        if not chunk:
            break
        data += chunk
    return data


@pytest.fixture
def echo_websocket() -> Iterator[int]:
    """Servidor WebSocket que responde "eco: <mensagem>"."""
    server = socket.create_server(("127.0.0.1", 0))

    def serve() -> None:
        connection, _ = server.accept()
        websocket = WSConnection(ConnectionType.SERVER)
        while data := connection.recv(65536):
            websocket.receive_data(data)
            for event in websocket.events():
                if isinstance(event, Request):
                    connection.sendall(websocket.send(AcceptConnection()))
                elif isinstance(event, TextMessage):
                    connection.sendall(websocket.send(TextMessage(data=f"eco: {event.data}")))
                elif isinstance(event, CloseConnection):
                    connection.sendall(websocket.send(event.response()))
                    return

    threading.Thread(target=serve, daemon=True).start()
    yield server.getsockname()[1]
    server.close()


class DescribeWebSocket:
    def test_records_the_messages_in_both_directions(
        self, proxy: Proxy, echo_websocket: int
    ) -> None:
        address = f"127.0.0.1:{echo_websocket}"
        client = WSConnection(ConnectionType.CLIENT)
        connection = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        connection.sendall(client.send(Request(host=address, target=f"http://{address}/ws")))

        def events_after(expected: type) -> object:
            while True:
                client.receive_data(connection.recv(65536))
                for event in client.events():
                    if isinstance(event, expected):
                        return event

        events_after(AcceptConnection)
        connection.sendall(client.send(TextMessage(data="olá")))
        reply = events_after(TextMessage)
        assert isinstance(reply, TextMessage) and reply.data == "eco: olá"

        row = wait(lambda: next((r for r in proxy.rows if r.status == "101"), None))
        messages = wait(lambda: proxy.engine.detail(row.id).websocket.count("\n") >= 5 or None)
        assert messages
        recorded = proxy.engine.detail(row.id).websocket
        assert "→ enviado" in recorded and "\nolá\n" in recorded
        assert "← recebido" in recorded and "\neco: olá\n" in recorded
        connection.close()


class DescribeSocksAndPortForwarding:
    def test_socks5_clients_are_proxied_and_recorded(self, proxy: Proxy, origin: str) -> None:
        socks_port, origin_port = _free_port(), int(origin.rsplit(":", 1)[1])
        socks = ProxySettings(socks_enabled=True, socks_port=socks_port)
        proxy.engine.apply_settings(Settings(proxy=socks))

        connection = _connect_when_open(socks_port)
        connection.sendall(b"\x05\x01\x00")  # SOCKS5, um método, sem autenticação
        assert connection.recv(2) == b"\x05\x00"
        connect = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
        connection.sendall(connect + origin_port.to_bytes(2, "big"))
        assert connection.recv(10)[:2] == b"\x05\x00"
        connection.sendall(
            f"GET /pelo-socks HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n".encode()
        )
        reply = _read_until(connection, lambda data: data.endswith(b'{"ok":true}'))
        connection.close()

        assert reply.startswith(b"HTTP/1.0 200") and paths() == ["/pelo-socks"]
        assert wait(lambda: proxy.rows[-1].path == "/pelo-socks" and proxy.rows[-1].status == "200")

    def test_a_forwarded_port_reaches_the_destination(self, proxy: Proxy, origin: str) -> None:
        listen_port, origin_port = _free_port(), int(origin.rsplit(":", 1)[1])
        forward = PortForward(
            "tcp",
            listen_port=listen_port,
            destination_host="127.0.0.1",
            destination_port=origin_port,
        )
        proxy.engine.apply_settings(Settings(proxy=ProxySettings(port_forwards=(forward,))))

        connection = _connect_when_open(listen_port)
        connection.sendall(b"GET /encaminhada HTTP/1.1\r\nHost: qualquer\r\n\r\n")
        reply = _read_until(connection, lambda data: data.endswith(b'{"ok":true}'))
        connection.close()
        assert reply.startswith(b"HTTP/1.0 200") and paths() == ["/encaminhada"]


# AMF0: versão 0, nenhum cabeçalho, uma mensagem ("alvo", "/1") cujo valor é o número 42.
AMF_PACKET = b"\x00\x00\x00\x00\x00\x01\x00\x04alvo\x00\x02/1\xff\xff\xff\xff\x00" + struct.pack(
    ">d", 42.0
)


class _AmfOrigin(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/x-amf")
        self.send_header("Content-Length", str(len(AMF_PACKET)))
        self.end_headers()
        self.wfile.write(AMF_PACKET)

    def log_message(self, format: str, *args: object) -> None:
        pass


class DescribeAmf:
    def test_hands_the_amf_body_to_the_tree_view(self, proxy: Proxy, origin: str) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _AmfOrigin)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            proxy.get(f"http://127.0.0.1:{server.server_port}/gateway")
            proxy.get(f"{origin}/json")
        finally:
            server.shutdown()
        amf_row, json_row = proxy.latest().values()
        detail = proxy.engine.detail(amf_row.id)
        assert detail.amf == AMF_PACKET and proxy.engine.detail(json_row.id).amf == b""
        assert proxy.engine.detail(amf_row.id, pretty_of="request").amf == b""

        def flatten(node: TreeNode) -> str:
            return " ".join([node.name, node.value, *(flatten(c) for c in node.children)])

        assert "alvo" in flatten(amf_tree(detail.amf)) and "42" in flatten(amf_tree(detail.amf))


@pytest.fixture
def descriptor(tmp_path: Path) -> str:
    """Descritor de loja.Pedido (id: int64, cliente: string)."""
    file = descriptor_pb2.FileDescriptorProto(name="loja.proto", package="loja")
    message = file.message_type.add(name="Pedido")
    message.field.add(name="id", number=1, type=3, label=1)
    message.field.add(name="cliente", number=2, type=9, label=1)
    path = tmp_path / "loja.desc"
    path.write_bytes(descriptor_pb2.FileDescriptorSet(file=[file]).SerializeToString())
    return str(path)


class _ProtobufOrigin(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"\x08\x2a\x12\x03Ana"  # id=42, cliente="Ana"
        self.send_response(200)
        content_type = "application/x-protobuf"
        if self.path == "/com-tipo":
            content_type += "; messageType=loja.Pedido"
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass


class DescribeProtobufWithDescriptors:
    def test_names_the_fields_using_the_configured_descriptors(
        self, proxy: Proxy, descriptor: str
    ) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProtobufOrigin)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_port}"
        mapping = ProtobufMapping(Location(path="/mapeado"), "loja.Pedido")
        settings = Settings(protobuf=Protobuf(descriptors=(descriptor,), mappings=(mapping,)))
        proxy.engine.apply_settings(settings)
        try:
            for path in ("/com-tipo", "/mapeado", "/sem-tipo"):
                proxy.get(f"{base}{path}")
        finally:
            server.shutdown()

        views = {
            row.path: proxy.engine.detail(row.id, view=VIEW_NAME).pretty
            for row in proxy.latest().values()
        }
        assert views["/com-tipo"] == views["/mapeado"] == 'id: 42\ncliente: "Ana"\n'
        assert "Informe o tipo" in views["/sem-tipo"]


class _RecordingOrigin(http.server.BaseHTTPRequestHandler):
    bodies: ClassVar[list[bytes]] = []

    def do_POST(self) -> None:
        self.bodies.append(self.rfile.read(int(self.headers["Content-Length"])))
        self.send_response(204)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


class DescribeEditingBinaryBodies:
    PEDIDO = b"\x08\x2a\x12\x03Ana"  # id=42, cliente="Ana"

    @pytest.fixture
    def recording(self) -> Iterator[str]:
        _RecordingOrigin.bodies = []
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RecordingOrigin)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{server.server_port}"
        server.shutdown()

    def _post(self, proxy: Proxy, url: str) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
        headers = {"Content-Type": "application/x-protobuf; messageType=loja.Pedido"}
        connection.request("POST", url, body=self.PEDIDO, headers=headers)
        connection.getresponse().read()

    def test_a_protobuf_body_edited_at_a_breakpoint_reaches_the_server(
        self, proxy: Proxy, recording: str, descriptor: str
    ) -> None:
        proxy.engine.apply_settings(Settings(protobuf=Protobuf(descriptors=(descriptor,))))
        proxy.engine.set_breakpoint("~q")
        client = threading.Thread(target=self._post, args=(proxy, f"{recording}/pedido"))
        client.start()
        paused = wait_paused(proxy)
        text = proxy.engine.protobuf_text(paused.id, "request")
        assert text == 'id: 42\ncliente: "Ana"\n'
        body = proxy.engine.protobuf_encode(paused.id, "request", text.replace("42", "7"))
        request_text = proxy.engine.detail(paused.id).request
        proxy.engine.resume(paused.id, request_text, "", body)
        client.join(timeout=5)
        assert _RecordingOrigin.bodies == [b"\x08\x07\x12\x03Ana"]

    def test_replay_sends_the_edited_body(
        self, proxy: Proxy, recording: str, descriptor: str
    ) -> None:
        proxy.engine.apply_settings(Settings(protobuf=Protobuf(descriptors=(descriptor,))))
        self._post(proxy, f"{recording}/pedido")
        row = proxy.rows[-1]
        edited = proxy.engine.protobuf_encode(row.id, "request", "id: 9")
        proxy.engine.replay(row.id, proxy.engine.detail(row.id).request, body=edited)
        wait(lambda: len(_RecordingOrigin.bodies) == 2)
        assert _RecordingOrigin.bodies == [self.PEDIDO, b"\x08\x09"]

    def test_releasing_unchanged_ignores_the_edits(self, proxy: Proxy, recording: str) -> None:
        proxy.engine.set_breakpoint("~q")
        client = threading.Thread(target=self._post, args=(proxy, f"{recording}/pedido"))
        client.start()
        paused = wait_paused(proxy)
        proxy.engine.resume_unchanged(paused.id)
        client.join(timeout=5)
        assert _RecordingOrigin.bodies == [self.PEDIDO]
