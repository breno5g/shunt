"""Gravação de sessões nos formatos do Charles.

As provas de ida e volta passam pelo charles_io (o leitor do projeto). As que usam o Charles
de verdade como oráculo só rodam com CHARLES_BIN definido; elas o executam com a pasta
pessoal do Java numa pasta temporária, para não mexer no ~/.charles.
"""

import base64
import gzip
import json
import os
import shutil
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from mitmproxy import connection, flow, http

from alfandega.proxy import charles_io
from alfandega.proxy.charles_export import save

DATA = Path(__file__).parent.parent / "data" / "charles"
CHARLES = os.environ.get("CHARLES_BIN")
needs_charles = pytest.mark.skipif(
    not CHARLES or not Path(CHARLES).exists(), reason="CHARLES_BIN não definido"
)
TEXT_FORMATS = [".chlsj", ".chlsx", ".trace"]

T0 = datetime.fromisoformat("2026-11-18T13:10:00-03:00").timestamp()
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC"
)
CITY_JSON = '{"cidade":"São Paulo","ok":true}'.encode()
# Nível e mtime incomuns: recomprimir não daria estes bytes.
GZIPPED = gzip.compress(CITY_JSON * 3, compresslevel=1, mtime=12345)
MULTIPART = b'--XX\r\nContent-Disposition: form-data; name="a"\r\n\r\nv\xc3\xa1\r\n--XX--\r\n'
# A marca do .trace deste flow seria "--EOF-<início em ms>-": o corpo já a contém.
MARKED = f"linha1\r\nlinha2\rlinha3\n]]> fim é\n--EOF-{round((T0 + 12.1) * 1000)}-\n\n".encode()

# (caminho, Content-Type, corpo da resposta, como o JSON deve levar o corpo)
BODIES: list[tuple[str, str, bytes, str]] = [
    ("/latin1", "text/plain; charset=ISO-8859-1", "ação é útil".encode("latin-1"), "text"),
    ("/cp1252", "text/html; charset=windows-1252", "preço: 5 € “ok”".encode("cp1252"), "text"),
    ("/sem-charset", "text/plain", bytes(range(0x20, 0x100)), "text"),
    ("/emoji", 'text/plain; charset="UTF-8"', "olá 😀 fim".encode(), "base64"),
    ("/sjis", "text/plain; charset=Shift_JIS", "日本語のテキスト".encode("shift_jis"), "base64"),
    ("/bom", "text/plain; charset=utf-8", "\ufeffcom BOM".encode(), "base64"),
    ("/controle", "text/plain", b"a\x00b\x0bc\x1fd\r\n", "base64"),
    ("/img.png", "image/png", PNG, "base64"),
]


def _headers(pairs: list[tuple[str, str]]) -> http.Headers:
    return http.Headers([(name.encode(), value.encode()) for name, value in pairs])


def _flow(
    n: int,
    method: str,
    url: str,
    request_headers: list[tuple[str, str]],
    request_body: bytes = b"",
    *,
    status: int | None = 200,
    reason: str = "OK",
    response_headers: list[tuple[str, str]] | None = None,
    response_body: bytes = b"",
    version: str = "HTTP/1.1",
    server: connection.Server | None = None,
    tls: bool = False,
    error: str | None = None,
    comment: str = "",
) -> http.HTTPFlow:
    """Um flow como o proxy grava, com os bytes e tempos dados (o flow n começa em T0 + n)."""
    base = T0 + n
    request = http.Request.make(method, url)
    request.http_version = version
    request.headers, request.raw_content = _headers(request_headers), request_body
    request.timestamp_start, request.timestamp_end = base + 0.100, base + 0.105
    if version == "HTTP/2.0":
        request.authority = request.host
    if server is None:
        server = connection.Server(address=(request.host, request.port))
        server.peername = ("93.184.216.34", request.port)
        server.timestamp_start, server.timestamp_tcp_setup = base + 0.110, base + 0.140
        server.timestamp_tls_setup = base + 0.180 if tls else None
    if tls:
        server.tls_version, server.cipher = "TLSv1.3", "TLS_AES_128_GCM_SHA256"
        server.alpn = b"h2" if version == "HTTP/2.0" else b"http/1.1"
    client = connection.Client(
        peername=("192.168.0.7", 50000 + n), sockname=("127.0.0.1", 8080), timestamp_start=base
    )
    result = http.HTTPFlow(client, server)
    result.request = request
    if status is not None:
        response = http.Response.make(status)
        response.http_version, response.reason = version, reason
        response.headers, response.raw_content = _headers(response_headers or []), response_body
        response.timestamp_start, response.timestamp_end = base + 0.281, base + 0.321
        result.response = response
    if error:
        result.error = flow.Error(error, timestamp=base + 0.2)
    result.comment = comment
    return result


def _session() -> list[http.HTTPFlow]:
    """HTTPS com TLS, formulário, gzip na rede, binário, charsets, chunked, cabeçalhos
    repetidos, pedido sem resposta, erros, HTTP/2, conexão reaproveitada e HTTP/1.0."""
    host, keep = [("Host", "exemplo.test")], [("Host", "keep.exemplo.test")]
    shared = connection.Server(address=("keep.exemplo.test", 443))
    shared.peername = ("93.184.216.35", 443)
    shared.timestamp_start, shared.timestamp_tcp_setup = T0 + 30.0, T0 + 30.020
    shared.timestamp_tls_setup = T0 + 30.050
    flows = [
        _flow(
            1,
            "GET",
            "https://api.exemplo.test/busca?q=caf%C3%A9&n=2",
            [("Host", "api.exemplo.test"), ("X-Dup", "1"), ("X-Dup", "2")],
            response_headers=[("Content-Type", "application/json; charset=utf-8")],
            response_body=CITY_JSON,
            tls=True,
            comment="nota do usuário",
        ),
        _flow(
            2,
            "POST",
            "http://exemplo.test:8080/login",
            [("Host", "exemplo.test:8080"), ("Content-Type", "application/x-www-form-urlencoded")],
            b"usuario=ana&senha=s%C3%A9gredo",
            status=302,
            reason="Found",
            response_headers=[
                ("Location", "/painel"),
                ("Set-Cookie", "a=1"),
                ("Set-Cookie", "b=2"),
            ],
        ),
        _flow(
            3,
            "GET",
            "https://exemplo.test/gzip",
            [*host, ("Accept-Encoding", "gzip")],
            response_headers=[("Content-Type", "application/json"), ("Content-Encoding", "gzip")],
            response_body=GZIPPED,
            tls=True,
        ),
    ]
    flows += [
        _flow(
            4 + i,
            "GET",
            f"http://exemplo.test{path}",
            host,
            response_headers=[("Content-Type", content_type)],
            response_body=body,
        )
        for i, (path, content_type, body, _) in enumerate(BODIES)
    ]
    flows += [
        _flow(
            12,
            "POST",
            "http://exemplo.test/multipart?x=]]>&y=<1>",
            [*host, ("Content-Type", "multipart/form-data; boundary=XX")],
            MULTIPART,
            response_headers=[("Content-Type", "text/plain; charset=utf-8")],
            response_body=MARKED,
        ),
        _flow(
            13,
            "GET",
            "http://exemplo.test/chunked",
            host,
            response_headers=[("Content-Type", "text/plain"), ("Transfer-Encoding", "chunked")],
            response_body="olá em pedaços".encode(),
        ),
        _flow(14, "GET", "http://exemplo.test/pendente", host, status=None),
        _flow(
            15,
            "GET",
            "http://recusa.exemplo.test/falhou",
            [("Host", "recusa.exemplo.test")],
            status=None,
            error="Connection refused\nsegunda linha",
            server=connection.Server(address=("recusa.exemplo.test", 80)),
        ),
        _flow(
            16,
            "GET",
            "https://h2.exemplo.test/api?x=1",
            [("accept", "application/json")],
            response_headers=[("content-type", "application/json")],
            response_body=b'{"h2":true}',
            version="HTTP/2.0",
            reason="",
            tls=True,
        ),
        _flow(17, "GET", "https://keep.exemplo.test/1", keep, server=shared, tls=True),
        _flow(18, "GET", "https://keep.exemplo.test/2", keep, server=shared, tls=True),
        _flow(
            19,
            "GET",
            "http://exemplo.test/http10",
            host,
            response_body=b"velho",
            version="HTTP/1.0",
        ),
        _flow(
            20,
            "PUT",
            "http://exemplo.test/req-gzip",
            [*host, ("Content-Type", "application/json"), ("Content-Encoding", "gzip")],
            gzip.compress(CITY_JSON, mtime=0),
            status=204,
            reason="No Content",
        ),
        _flow(21, "GET", "http://exemplo.test/cortada", host, response_body=b"meta", error="reset"),
    ]
    return flows


def _ms(timestamp: float | None) -> int | None:
    return None if timestamp is None else round(timestamp * 1000)


def _snapshot(item: http.HTTPFlow, client_port: bool = True) -> dict[str, Any]:
    """O que os formatos de texto do Charles guardam, com os tempos em milissegundos."""
    request, response, server = item.request, item.response, item.server_conn
    client = item.client_conn.peername
    return {
        "request": (
            request.method,
            request.scheme,
            request.host,
            request.port,
            request.path,
            request.http_version,
            request.authority,
            list(request.headers.fields),
            request.raw_content,
            _ms(request.timestamp_start),
            _ms(request.timestamp_end),
        ),
        "client": client and (client[0], client[1] if client_port else 0),
        "server": (server.address, server.peername and server.peername[0]),
        "response": response
        and (
            response.http_version,
            response.status_code,
            response.reason,
            list(response.headers.fields),
            response.raw_content,
            _ms(response.timestamp_start),
            _ms(response.timestamp_end),
        ),
    }


def _saved(flows: list[http.HTTPFlow], path: Path) -> Path:
    save(flows, path)
    return path


def _by_path(items: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {item["path"]: item for item in items}


@pytest.mark.parametrize("suffix", TEXT_FORMATS)
class DescribeRoundTrip:
    def test_reads_back_every_field_with_exact_bodies(self, tmp_path: Path, suffix: str) -> None:
        flows = _session()
        loaded = charles_io.load(_saved(flows, tmp_path / f"sessao{suffix}"))
        # O .trace não tem a porta do cliente.
        port = suffix != ".trace"
        assert [_snapshot(f, port) for f in loaded] == [_snapshot(f, port) for f in flows]

    @pytest.mark.parametrize("name", ["rico.chlsj", "cru.chlsj", "rico.trace", "cru.xml"])
    def test_reads_back_sessions_opened_from_charles_files(
        self, tmp_path: Path, suffix: str, name: str
    ) -> None:
        flows = charles_io.load(DATA / name)
        loaded = charles_io.load(_saved(flows, tmp_path / f"sessao{suffix}"))
        port = suffix != ".trace"
        assert [_snapshot(f, port) for f in loaded] == [_snapshot(f, port) for f in flows]

    def test_writes_the_same_bytes_for_the_same_flows(self, tmp_path: Path, suffix: str) -> None:
        first = _saved(_session(), tmp_path / f"a{suffix}").read_bytes()
        assert _saved(_session(), tmp_path / f"b{suffix}").read_bytes() == first

    def test_writes_an_empty_session(self, tmp_path: Path, suffix: str) -> None:
        assert charles_io.load(_saved([], tmp_path / f"vazia{suffix}")) == []


class DescribeJsonSession:
    def _items(self, tmp_path: Path) -> dict[str, dict[str, Any]]:
        return _by_path(json.loads(_saved(_session(), tmp_path / "s.chlsj").read_bytes()))

    @pytest.mark.parametrize(("path", "kind"), [(p, kind) for p, _, _, kind in BODIES])
    def test_writes_text_only_where_it_comes_back_byte_for_byte(
        self, tmp_path: Path, path: str, kind: str
    ) -> None:
        body = self._items(tmp_path)[path]["response"]["body"]
        assert ("text" if "text" in body else "base64") == kind

    def test_keeps_the_charset_beside_the_text(self, tmp_path: Path) -> None:
        body = self._items(tmp_path)["/cp1252"]["response"]["body"]
        assert body == {"text": "preço: 5 € “ok”", "charset": "windows-1252"}

    def test_writes_a_compressed_body_as_it_crossed_the_network(self, tmp_path: Path) -> None:
        response = self._items(tmp_path)["/gzip"]["response"]
        assert response["contentEncoding"] == "gzip"
        assert response["body"] == {
            "encoding": "base64",
            "encoded": base64.b64encode(GZIPPED).decode(),
        }

    def test_writes_times_durations_sizes_and_tls(self, tmp_path: Path) -> None:
        item = self._items(tmp_path)["/busca"]
        start = datetime.fromisoformat(item["times"]["start"]).timestamp()
        assert start == pytest.approx(T0 + 1.100)
        assert item["durations"] == {
            "total": 291,  # do pedido ao fim da resposta (221) + connect (30) + TLS (40)
            "dns": None,
            "connect": 30,
            "ssl": 40,
            "request": 5,
            "response": 40,
            "latency": 176,
        }
        assert item["ssl"] == {"protocol": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256"}
        assert item["alpn"] == {"protocol": "http/1.1"}
        assert item["notes"] == "nota do usuário"
        assert (item["query"], item["remoteAddress"]) == (
            "q=caf%C3%A9&n=2",
            "api.exemplo.test/93.184.216.34",
        )
        sizes = item["request"]["sizes"]["headers"] + item["response"]["sizes"]["headers"]
        assert item["totalSize"] == sizes + len(CITY_JSON)

    def test_charges_connect_and_tls_only_to_the_first_flow_of_a_connection(
        self, tmp_path: Path
    ) -> None:
        items = self._items(tmp_path)
        first, second = items["/1"]["durations"], items["/2"]["durations"]
        assert (first["connect"], first["ssl"]) == (20, 30)
        assert (second["connect"], second["ssl"]) == (None, None)

    def test_writes_the_status_charles_uses_for_each_outcome(self, tmp_path: Path) -> None:
        items = self._items(tmp_path)
        statuses = {path: items[path]["status"] for path in ("/busca", "/pendente", "/falhou")}
        assert statuses == {
            "/busca": "COMPLETE",
            "/pendente": "RECEIVED_REQUEST_BODY",
            "/falhou": "EXCEPTION",
        }
        assert items["/falhou"]["exception"] == "Connection refused\nsegunda linha"
        assert "header" not in items["/falhou"]["response"]

    def test_says_connecting_while_the_server_was_not_reached(self, tmp_path: Path) -> None:
        server = connection.Server(address=("exemplo.test", 80))
        waiting = _flow(1, "GET", "http://exemplo.test/", [], status=None, server=server)
        item = json.loads(_saved([waiting], tmp_path / "s.chlsj").read_bytes())[0]
        assert item["status"] == "CONNECTING"

    def test_spells_http2_the_way_charles_keeps_the_first_line(self, tmp_path: Path) -> None:
        item = self._items(tmp_path)["/api"]
        assert item["protocolVersion"] == "HTTP/2"
        assert item["request"]["header"]["firstLine"] == "GET /api?x=1 HTTP/2.0"
        assert item["request"]["header"]["headers"][0] == {
            "name": ":authority",
            "value": "h2.exemplo.test",
        }
        assert item["response"]["header"]["firstLine"] == "HTTP/2.0 200"

    def test_escapes_header_bytes_that_are_not_utf8(self, tmp_path: Path) -> None:
        item = _flow(1, "GET", "http://exemplo.test/", [("Host", "exemplo.test")])
        item.request.headers = http.Headers([(b"X-Latin", b"caf\xe9")])
        path = _saved([item], tmp_path / "bytes.chlsj")
        assert b'"caf\\udce9"' in path.read_bytes()
        assert charles_io.load(path)[0].request.headers.fields == ((b"X-Latin", b"caf\xe9"),)


class DescribeXmlSession:
    def test_writes_every_body_in_base64(self, tmp_path: Path) -> None:
        root = charles_io._parse_xml(_saved(_session(), tmp_path / "s.chlsx").read_bytes())
        bodies = list(root.iter("body"))
        assert bodies
        assert all(body.attrib == {"encoding": "base64"} for body in bodies)

    def test_refuses_header_bytes_xml_cannot_hold(self, tmp_path: Path) -> None:
        item = _flow(1, "GET", "http://exemplo.test/", [("Host", "exemplo.test")])
        item.request.headers = http.Headers([(b"X-Latin", b"caf\xe9")])
        with pytest.raises(
            ValueError, match=r"Não foi possível gravar s\.xml: .*\.chlsj ou \.trace"
        ):
            save([item], tmp_path / "s.xml")
        assert list(tmp_path.iterdir()) == []


class DescribeHttpTrace:
    def test_grows_the_marker_until_it_is_not_in_the_block(self, tmp_path: Path) -> None:
        data = _saved(_session(), tmp_path / "s.trace").read_bytes()
        marker = f"--EOF-{round((T0 + 12.1) * 1000)}-".encode()
        assert b"Response-Body:<<" + marker + b"0\n" + MARKED + b"\n" + marker + b"0\n" in data

    def test_writes_the_error_the_way_charles_does(self, tmp_path: Path) -> None:
        data = _saved(_session(), tmp_path / "s.trace").read_bytes()
        assert (
            b"\nException: com.xk72.proxy.ProxyException: Connection refused segunda linha\n"
            in data
        )


class DescribeSave:
    @pytest.mark.parametrize("name", ["sessao.har", "sessao.saz", "sessao", "sessao.chlsz"])
    def test_refuses_a_suffix_that_is_not_charles(self, tmp_path: Path, name: str) -> None:
        with pytest.raises(ValueError, match="não suportado"):
            save(_session(), tmp_path / name)

    @pytest.mark.parametrize("name", ["SESSAO.XML", "Sessao.ChlsJ", "s.TRACE"])
    def test_picks_the_format_by_suffix_ignoring_case(self, tmp_path: Path, name: str) -> None:
        assert len(charles_io.load(_saved(_session(), tmp_path / name))) == len(_session())

    def test_keeps_the_previous_file_when_writing_fails(self, tmp_path: Path) -> None:
        target = tmp_path / "s.xml"
        target.write_bytes(b"antigo")
        bad = _flow(1, "GET", "http://exemplo.test/", [("X", "\x01")])
        with pytest.raises(ValueError, match="XML não aceita"):
            save([bad], target)
        assert target.read_bytes() == b"antigo"
        assert [p.name for p in tmp_path.iterdir()] == ["s.xml"]

    def test_removes_the_temporary_file_when_the_rename_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(*_: object) -> None:
            raise PermissionError(13, "Permission denied")

        monkeypatch.setattr(Path, "replace", refuse)
        with pytest.raises(
            ValueError, match=r"Não foi possível gravar s\.chlsj: Permission denied"
        ):
            save(_session(), tmp_path / "s.chlsj")
        assert list(tmp_path.iterdir()) == []

    def test_raises_value_error_for_a_folder_that_does_not_exist(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match=r"Não foi possível gravar s\.trace"):
            save(_session(), tmp_path / "falta" / "s.trace")

    def test_creates_the_file_with_the_usual_permissions(self, tmp_path: Path) -> None:
        usual = tmp_path / "comum"
        usual.write_bytes(b"")
        saved = _saved(_session(), tmp_path / "s.chlsj")
        assert saved.stat().st_mode == usual.stat().st_mode


class DescribeNativeChls:
    def test_tells_the_user_to_save_as_json_without_charles(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("PATH", str(tmp_path))
        monkeypatch.delenv("CHARLES_BIN", raising=False)
        with pytest.raises(ValueError, match=r"Salve como JSON do Charles \(\.chlsj\)"):
            save(_session(), tmp_path / "s.chls")
        assert not (tmp_path / "s.chls").exists()

    @pytest.mark.parametrize("binary", ["false", "true", "/nao/existe/charles"])
    def test_raises_when_the_converter_fails_or_writes_nothing(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, binary: str
    ) -> None:
        monkeypatch.setenv("CHARLES_BIN", shutil.which(binary) or binary)
        monkeypatch.setenv("PATH", str(tmp_path))
        with pytest.raises(ValueError, match=r"\.chlsj"):
            save(_session(), tmp_path / "s.chls")
        assert not (tmp_path / "s.chls").exists()

    def test_runs_charles_on_our_json_with_its_home_in_a_temporary_folder(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        log = tmp_path / "chamada.txt"
        fake = tmp_path / "charles"
        fake.write_text(
            f'#!/bin/sh\nprintf "%s\\n%s\\n%s\\n" "$1" "$JAVA_TOOL_OPTIONS" "$2" > {log}\n'
            'cp "$2" "$3"\n'
        )
        fake.chmod(0o755)
        monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}/usr/bin{os.pathsep}/bin")
        flows = _session()
        target = _saved(flows, tmp_path / "s.chls")
        command, options, source = log.read_text().splitlines()
        home = options.removeprefix("-Duser.home=")
        assert command == "convert"
        assert home != str(Path.home()) and not Path(home).exists()
        assert Path(source).suffix == ".chlsj"
        assert target.read_bytes() == _saved(flows, tmp_path / "s.chlsj").read_bytes()


def _convert(source: Path, target: Path) -> Path:
    """Converte com o Charles de verdade, com a pasta pessoal do Java numa pasta temporária."""
    assert CHARLES
    with tempfile.TemporaryDirectory() as home:
        subprocess.run(
            [CHARLES, "convert", str(source), str(target)],
            check=True,
            capture_output=True,
            timeout=120,
            env={**os.environ, "JAVA_TOOL_OPTIONS": f"-Duser.home={home}"},
        )
    assert target.stat().st_size > 0
    return target


def _trace(path: Path) -> list[dict[str, bytes]]:
    return list(charles_io._trace_blocks(path.read_bytes()))


@pytest.fixture(scope="module")
def charles_views(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Nossos arquivos e o que o Charles fez deles; convertidos uma vez para o módulo."""
    folder = tmp_path_factory.mktemp("charles")
    flows = _session()
    files = {suffix: _saved(flows, folder / f"nosso{suffix}") for suffix in TEXT_FORMATS}
    conversions = {
        "json-trace": (".chlsj", ".trace"),
        "json-json": (".chlsj", ".chlsj"),
        "json-har": (".chlsj", ".har"),
        "xml-trace": (".chlsx", ".trace"),
        "xml-xml": (".chlsx", ".chlsx"),
        "trace-trace": (".trace", ".trace"),
    }
    views = {f"nosso{suffix}": path for suffix, path in files.items()}
    for name, (source, target) in conversions.items():
        views[name] = _convert(files[source], folder / f"{name}{target}")
    return views


@needs_charles
class DescribeCharlesAsOracle:
    @pytest.mark.parametrize("view", ["json-trace", "xml-trace"])
    def test_charles_reads_every_header_and_body_byte_for_byte(
        self, charles_views: dict[str, Path], view: str
    ) -> None:
        # O .trace que o Charles grava leva os cabeçalhos e os corpos crus que ele entendeu.
        ours = _trace(charles_views["nosso.trace"])[1:]
        if view == "xml-trace":  # o XML não tem onde guardar a mensagem de erro
            for block in ours:
                block.pop("Exception", None)
        assert _trace(charles_views[view])[1:] == ours

    def test_charles_writes_our_trace_for_the_same_transactions(
        self, charles_views: dict[str, Path]
    ) -> None:
        theirs, ours = _trace(charles_views["json-trace"]), _trace(charles_views["nosso.trace"])
        assert theirs[0]["Generator"].startswith(b"Charles/")
        assert theirs[1:] == ours[1:]

    def test_charles_rewrites_our_json_with_the_same_structure(
        self, charles_views: dict[str, Path]
    ) -> None:
        ours = _by_path(json.loads(charles_views["nosso.chlsj"].read_bytes()))
        theirs = _by_path(json.loads(charles_views["json-json"].read_bytes()))
        for path, item in ours.items():
            other = theirs[path]
            # O importador do Charles ignora clientPort; e para um pedido ainda sem resposta
            # ele calcula a duração com o relógio de agora.
            assert other.pop("clientPort") == 0
            item.pop("clientPort")
            if item["status"] == "RECEIVED_REQUEST_BODY":
                for entry in (item, other):
                    del entry["durations"]["total"], entry["speeds"]["overall"]
            # Corpos que gravamos diferente de propósito: comprimido como veio da rede, BOM e
            # Shift_JIS em base64 (o Charles grava descomprimido, sem o BOM e em texto).
            for side in ("request", "response"):
                if path in ("/gzip", "/req-gzip", "/bom", "/sjis") and "body" in item[side]:
                    del item[side]["body"], other[side]["body"]
            assert other == item, path

    def test_charles_rewrites_our_xml_with_the_same_structure(
        self, charles_views: dict[str, Path]
    ) -> None:
        def tree(path: Path) -> list[tuple[str, dict[str, str], str]]:
            root = charles_io._parse_xml(charles_io._keep_carriage_returns(path.read_bytes()))
            out = []
            for node in root.iter():
                attributes = {k: v for k, v in node.attrib.items() if k != "clientPort"}
                if node.attrib.get("status") == "RECEIVED_REQUEST_BODY":
                    for key in ("duration", "overallSpeed"):
                        attributes.pop(key, None)
                if node.tag != "body":  # o Charles grava texto onde gravamos base64
                    out.append((node.tag, attributes, (node.text or "").strip()))
            return out

        assert tree(charles_views["xml-xml"]) == tree(charles_views["nosso.chlsx"])

    def test_charles_adds_a_line_break_to_every_body_of_a_trace(
        self, charles_views: dict[str, Path]
    ) -> None:
        # Defeito do importador de .trace do Charles, que acontece também com os arquivos dele.
        theirs, ours = (
            _trace(charles_views["trace-trace"])[1:],
            _trace(charles_views["nosso.trace"])[1:],
        )
        for block, our in zip(theirs, ours, strict=True):
            for key in our.keys() & {"Request-Body", "Response-Body"}:
                assert block[key] == our[key] + b"\n"
                block[key] = our[key]
        assert theirs == ours

    def test_charles_understands_methods_urls_statuses_and_headers(
        self, charles_views: dict[str, Path]
    ) -> None:
        entries = json.loads(charles_views["json-har"].read_bytes())["log"]["entries"]
        answered = [f for f in _session() if f.response]  # o HAR do Charles omite os sem resposta
        assert [
            (
                e["request"]["method"],
                e["request"]["url"],
                [
                    (h["name"], h["value"])
                    for h in e["request"]["headers"]
                    if h["name"] != ":authority"
                ],
                e["response"]["status"],
                [(h["name"], h["value"]) for h in e["response"]["headers"]],
            )
            for e in entries
        ] == [
            (
                f.request.method,
                f.request.pretty_url,
                list(f.request.headers.items(multi=True)),
                f.response.status_code,
                list(f.response.headers.items(multi=True)),
            )
            for f in answered
            if f.response
        ]

    def test_saves_a_native_session_charles_converts_back(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert CHARLES
        monkeypatch.setenv("PATH", "/usr/bin:/bin")
        monkeypatch.setenv("CHARLES_BIN", CHARLES)
        flows = _session()
        target = _saved(flows, tmp_path / "s.chls")
        assert target.read_bytes()[:2] == b"\xac\xed"  # serialização Java
        # O .trace que o Charles grava do .chls traz os corpos crus, byte a byte.
        blocks = _trace(_convert(target, tmp_path / "s.trace"))[1:]
        assert blocks == _trace(_saved(flows, tmp_path / "nosso.trace"))[1:]
