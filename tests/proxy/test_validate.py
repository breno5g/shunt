import http.server
import json
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field

import pytest

from alfandega.proxy import validate as validate_module
from alfandega.proxy.validate import ValidationMessage, validate

HTML = "<!DOCTYPE html><title>é</title><p>".encode()


@dataclass
class Received:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes


@dataclass
class Canned:
    """O que o validador de mentira responde, e o que ele recebeu."""

    status: int = 200
    body: bytes = b'{"messages": []}'
    headers: dict[str, str] = field(default_factory=dict)
    stalled: bool = False
    release: threading.Event = field(default_factory=threading.Event)
    received: list[Received] = field(default_factory=list)
    url: str = ""


class FakeValidator(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.canned = Canned(url=f"http://127.0.0.1:{self.server_address[1]}/nu/")


class Handler(http.server.BaseHTTPRequestHandler):
    def _handle(self) -> None:
        assert isinstance(self.server, FakeValidator)
        canned = self.server.canned
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        headers = {name.lower(): value for name, value in self.headers.items()}
        canned.received.append(Received(self.command, self.path, headers, body))
        if canned.stalled:
            canned.release.wait(10)
        self.send_response(canned.status)
        for name, value in canned.headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(canned.body)))
        self.end_headers()
        self.wfile.write(canned.body)

    do_GET = do_POST = _handle

    def log_message(self, format: str, *args: object) -> None:
        pass


def _serving() -> Iterator[Canned]:
    server = FakeValidator()
    # O intervalo curto é só para o shutdown() do fim de cada teste não esperar meio segundo.
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    try:
        yield server.canned
    finally:
        server.canned.release.set()
        server.shutdown()
        server.server_close()


@pytest.fixture(autouse=True)
def _no_system_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("no_proxy", "*")  # o urllib não desvia o teste para um proxy do ambiente


validator = pytest.fixture(_serving)
elsewhere = pytest.fixture(_serving)


def _reply(*messages: dict[str, object]) -> bytes:
    return json.dumps({"url": "data:…", "messages": list(messages)}).encode()


class DescribeTheRequest:
    def test_posts_the_document_with_its_content_type_to_the_json_api(
        self, validator: Canned
    ) -> None:
        assert validate(HTML, "text/html; charset=utf-8", validator.url) == []
        [request] = validator.received
        assert (request.method, request.path, request.body) == ("POST", "/nu/?out=json", HTML)
        assert request.headers["content-type"] == "text/html; charset=utf-8"

    def test_identifies_itself_with_a_generic_user_agent_only(self, validator: Canned) -> None:
        validate(HTML, "text/html", validator.url)
        headers = validator.received[0].headers
        assert headers["user-agent"] == "alfandega-validate"
        assert not {"cookie", "authorization", "referer", "from"} & headers.keys()

    def test_replaces_the_query_of_the_endpoint(self, validator: Canned) -> None:
        validate(HTML, "text/html", validator.url + "?out=html&x=1#topo")
        assert validator.received[0].path == "/nu/?out=json"

    @pytest.mark.parametrize(
        "content_type",
        ["text/html", "application/xhtml+xml", "Text/CSS; charset=utf-8", "image/svg+xml"],
    )
    def test_accepts_html_xhtml_css_and_svg(self, validator: Canned, content_type: str) -> None:
        assert validate(b"x", content_type, validator.url) == []
        assert validator.received[0].headers["content-type"] == content_type

    @pytest.mark.parametrize("content_type", ["", "application/json", "text/plain", "image/png"])
    def test_refuses_other_content_types_without_sending_anything(
        self, validator: Canned, content_type: str
    ) -> None:
        with pytest.raises(ValueError, match="só confere HTML"):
            validate(b"{}", content_type, validator.url)
        assert validator.received == []

    @pytest.mark.parametrize("endpoint", ["file:///etc/hostname", "ftp://a.com/", "validador", ""])
    def test_refuses_an_endpoint_that_is_not_http(self, endpoint: str) -> None:
        with pytest.raises(ValueError, match="Endereço de validador inválido"):
            validate(HTML, "text/html", endpoint)


class DescribeTheMessages:
    def test_turns_each_message_into_a_validation_message(self, validator: Canned) -> None:
        validator.body = _reply(
            {
                "type": "error",
                "lastLine": 3,
                "lastColumn": 20,
                "firstColumn": 14,
                "message": "Unclosed element “p”.",
                "extract": "<title>é</title><p>",
                "hiliteStart": 16,
                "hiliteLength": 3,
            },
            {
                "type": "info",
                "subType": "warning",
                "firstLine": 1,
                "lastLine": 2,
                "firstColumn": 5,
                "lastColumn": 9,
                "message": "Consider adding a “lang” attribute.",
                "extract": "<html>",
            },
            {"type": "info", "message": "The Content-Type was “text/html”."},
        )
        assert validate(HTML, "text/html", validator.url) == [
            ValidationMessage("erro", 3, 14, "Unclosed element “p”.", "<title>é</title><p>"),
            ValidationMessage("aviso", 1, 5, "Consider adding a “lang” attribute.", "<html>"),
            ValidationMessage("info", None, None, "The Content-Type was “text/html”.", ""),
        ]

    def test_reads_the_severity_from_type_and_subtype(self, validator: Canned) -> None:
        validator.body = _reply(
            {"type": "error", "subType": "fatal"},
            {"type": "non-document-error", "subType": "io"},
            {"type": "info", "subtype": "warning"},
            {"type": "info", "subType": "outro"},
        )
        found = validate(HTML, "text/html", validator.url)
        assert [message.severity for message in found] == ["erro", "erro", "aviso", "info"]

    def test_ignores_a_column_without_a_line_and_positions_that_are_not_numbers(
        self, validator: Canned
    ) -> None:
        validator.body = _reply(
            {"type": "error", "firstColumn": 4},
            {"type": "error", "lastLine": "7", "lastColumn": 2},
            {"type": "error", "lastLine": 7, "lastColumn": None},
        )
        found = validate(HTML, "text/html", validator.url)
        assert [(message.line, message.column) for message in found] == [
            (None, None),
            (None, None),
            (7, None),
        ]


class DescribeTheFailures:
    @pytest.mark.parametrize(
        "body",
        [
            b"",
            b"<html>erro</html>",
            b'{"messages": [}',
            b"\xff\xfe\x00",
            b"[]",
            b"{}",
            b'{"messages": {}}',
            b'{"messages": ["texto"]}',
            b'{"messages": [{"message": "sem tipo"}]}',
            b'{"messages": [{"type": "novidade"}]}',
            b"[" * 200_000,
        ],
    )
    def test_reports_a_malformed_reply(self, validator: Canned, body: bytes) -> None:
        validator.body = body
        with pytest.raises(ValueError, match="resposta inesperada"):
            validate(HTML, "text/html", validator.url)

    @pytest.mark.parametrize("status", [400, 403, 429, 500, 503])
    def test_reports_an_http_error_status(self, validator: Canned, status: int) -> None:
        validator.status = status
        with pytest.raises(ValueError, match=f"HTTP {status}"):
            validate(HTML, "text/html", validator.url)

    def test_refuses_a_reply_over_the_size_limit(
        self, validator: Canned, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(validate_module, "MAX_REPLY_BYTES", 40)
        validator.body = _reply({"type": "info", "message": "x" * 40})
        with pytest.raises(ValueError, match="grande demais"):
            validate(HTML, "text/html", validator.url)
        validator.body = b'{"messages": []}'
        assert validate(HTML, "text/html", validator.url) == []

    @pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
    def test_never_follows_a_redirect(
        self, validator: Canned, elsewhere: Canned, status: int
    ) -> None:
        validator.status = status
        validator.headers = {"Location": elsewhere.url.replace("127.0.0.1", "localhost")}
        with pytest.raises(ValueError, match="redirecionou para http://localhost"):
            validate(HTML, "text/html", validator.url)
        assert len(validator.received) == 1
        assert elsewhere.received == []

    def test_does_not_follow_a_redirect_on_the_same_host_either(self, validator: Canned) -> None:
        validator.status = 302
        validator.headers = {"Location": "/outro"}
        with pytest.raises(ValueError, match="redirecionou"):
            validate(HTML, "text/html", validator.url)
        assert len(validator.received) == 1

    def test_gives_up_when_the_validator_takes_too_long(self, validator: Canned) -> None:
        validator.stalled = True
        with pytest.raises(ValueError, match=r"não respondeu em 0\.2 s"):
            validate(HTML, "text/html", validator.url, timeout=0.2)

    def test_reports_a_validator_that_cannot_be_reached(self, validator: Canned) -> None:
        closed = FakeValidator()
        closed.server_close()
        with pytest.raises(ValueError, match="Não foi possível falar com o validador"):
            validate(HTML, "text/html", closed.canned.url, timeout=2)

    def test_refuses_a_content_type_that_would_inject_a_header(self, validator: Canned) -> None:
        with pytest.raises(ValueError, match="validador"):
            validate(HTML, "text/html; a=b\r\nX-Injetado: 1", validator.url)
        assert validator.received == []
