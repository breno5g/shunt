"""Leitura de sessões do Charles e do Fiddler e exportação em CSV.

Os arquivos em tests/data/charles saíram do `charles convert` do Charles 4.6.8:
- rico.*: um HAR escrito à mão, convertido para cada formato;
- cru.*: um XML com os corpos em base64 (bytes exatos), convertido para .chls e de lá para
  os outros formatos; é o caso de uma sessão gravada, em que o Charles guarda o corpo como
  veio da rede.
"""

import base64
import csv
import gzip
import io
import json
import os
import shutil
import socket
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest
from mitmproxy import http
from mitmproxy import io as flow_io
from mitmproxy.test import tflow

from alfandega.proxy import charles_io
from alfandega.proxy.charles_io import CSV_COLUMNS, export_csv, load

DATA = Path(__file__).parent.parent / "data" / "charles"
CHARLES = os.environ.get("CHARLES_BIN") or shutil.which("charles")
TEXT_FORMATS = [".chlsj", ".xml", ".trace"]

PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC"
)
ZSTD = base64.b64decode("KLUv/SAMYQAAenN0ZCDDqSBpc3Rv")
LONG_JSON = b'{"comprimido": true, "texto": "' + b"abc" * 40 + b'"}'
CITY_JSON = '{"cidade":"São Paulo","ok":true}'.encode()
MULTIPART = b'--XX\r\nContent-Disposition: form-data; name="a"\r\n\r\nv\xc3\xa1\r\n--XX--\r\n'

RICO_T0 = datetime(2026, 11, 18, 16, 10, tzinfo=UTC).timestamp()
CRU_T0 = datetime.fromisoformat("2026-11-18T13:10:00-03:00").timestamp()

# (método, URL, status, corpo do pedido, corpo da resposta)
RICO: list[tuple[str, str, int | None, bytes, bytes]] = [
    ("GET", "https://api.exemplo.test/busca?q=caf%C3%A9&n=2", 200, b"", b'{"itens":[1,2]}'),
    ("POST", "http://exemplo.test:8080/login", 302, b"usuario=ana&senha=s%C3%A9gredo", b""),
    ("GET", "https://exemplo.test/gzip-texto", 200, b"", LONG_JSON),
    ("GET", "https://exemplo.test/gzip-b64", 200, b"", LONG_JSON),
    ("GET", "https://exemplo.test/img.png", 200, b"", PNG),
    ("GET", "http://exemplo.test/utf8", 200, b"", "Olá, alfândega! ação — 日本語 €".encode()),
    ("GET", "http://exemplo.test/latin1", 200, b"", "Olá, alfândega! ação".encode()),
    ("GET", "http://exemplo.test/sem-resposta", None, b"", b""),
    (
        "POST",
        "http://exemplo.test/json",
        200,
        '{"nome":"João","ok":true}'.encode(),
        b"linha1\r\nlinha2 ]]> <x>&amp;</x>\n--EOF-123-\n\n",
    ),
    ("GET", "http://exemplo.test/html", 404, b"", "<html><body>não achei</body></html>\n".encode()),
]

# (caminho, corpo do pedido, corpo da resposta) — bytes que o servidor "mandou"
CRU: list[tuple[str, bytes, bytes | None]] = [
    ("/gzip?q=caf%C3%A9&n=2", b"", CITY_JSON),
    ("/latin1", b"", "ação é útil".encode("latin-1")),
    ("/bytes-altos", b"", bytes(range(0x20, 0x100))),
    ("/cp1252", b"", "preço: 5 € “ok”".encode("cp1252")),
    ("/png-gzip", b"", PNG),
    ("/req-gzip", CITY_JSON, b""),
    ("/multipart", MULTIPART, "linha1\r\nlinha2\rlinha3\n]]> fim é\n\n".encode()),
    ("/controle", b"", b"a\x00b\x0bc\x1fd\r\n"),
    ("/br", b"", "brotli é isto".encode()),
    ("/zstd", b"", "zstd é isto".encode()),
    ("/gzip-falso", b"", b"isto nao e gzip"),
    ("/falhou", b"", None),
]


def _snapshot(flow: http.HTTPFlow) -> tuple[object, ...]:
    """Tudo o que os formatos de texto do Charles guardam em comum."""
    request, response = flow.request, flow.response
    return (
        request.method,
        request.scheme,
        request.host,
        request.port,
        request.path,
        request.http_version,
        list(request.headers.items(multi=True)),
        request.content,
        request.timestamp_start,
        request.timestamp_end,
        flow.client_conn.peername,
        flow.server_conn.address,
        flow.server_conn.peername,
        response
        and (
            response.http_version,
            response.status_code,
            response.reason,
            list(response.headers.items(multi=True)),
            response.content,
            response.timestamp_start,
            response.timestamp_end,
        ),
    )


def _write(path: Path, content: bytes) -> Path:
    path.write_bytes(content)
    return path


def _saz(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


@pytest.mark.parametrize("suffix", TEXT_FORMATS)
class DescribeSessionConvertedFromHar:
    def test_loads_every_transaction_with_exact_bodies(self, suffix: str) -> None:
        flows = load(DATA / f"rico{suffix}")
        loaded = [
            (
                flow.request.method,
                flow.request.pretty_url,
                flow.response.status_code if flow.response else None,
                flow.request.content,
                flow.response.content if flow.response else b"",
            )
            for flow in flows
        ]
        assert loaded == RICO

    def test_reads_scheme_host_port_path_and_http_version(self, suffix: str) -> None:
        https, form, *_ = load(DATA / f"rico{suffix}")
        assert (https.request.scheme, https.request.host, https.request.port) == (
            "https",
            "api.exemplo.test",
            443,
        )
        assert https.request.path == "/busca?q=caf%C3%A9&n=2"
        assert https.request.http_version == "HTTP/2.0"
        assert https.request.is_http2
        assert https.response is not None
        assert https.response.http_version == "HTTP/2.0"
        assert (form.request.scheme, form.request.host, form.request.port) == (
            "http",
            "exemplo.test",
            8080,
        )
        assert form.request.http_version == "HTTP/1.1"

    def test_keeps_headers_in_order_including_repeated_ones(self, suffix: str) -> None:
        form = load(DATA / f"rico{suffix}")[1]
        assert list(form.request.headers.items(multi=True)) == [
            ("Host", "exemplo.test:8080"),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Content-Length", "27"),
        ]
        assert form.response is not None
        assert list(form.response.headers.items(multi=True)) == [
            ("Location", "/painel"),
            ("Content-Length", "0"),
            ("Set-Cookie", "a=1; Path=/"),
            ("Set-Cookie", "b=2; HttpOnly"),
        ]

    def test_reads_status_and_reason(self, suffix: str) -> None:
        flows = load(DATA / f"rico{suffix}")
        reasons = [flow.response.reason for flow in flows if flow.response]
        assert reasons == ["OK", "Found", "OK", "OK", "OK", "OK", "OK", "OK", "Not Found"]

    def test_reads_request_and_response_timestamps(self, suffix: str) -> None:
        for number, flow in enumerate(load(DATA / f"rico{suffix}"), start=1):
            base = RICO_T0 + number
            waited = (80 + number) / 1000
            assert flow.request.timestamp_start == pytest.approx(base + 0.283, abs=1e-4)
            assert flow.request.timestamp_end == pytest.approx(base + 0.285, abs=1e-4)
            if flow.response:
                start = base + 0.285 + waited
                assert flow.response.timestamp_start == pytest.approx(start, abs=1e-4)
                assert flow.response.timestamp_end == pytest.approx(start + 0.005, abs=1e-4)

    def test_leaves_the_response_empty_when_there_was_none(self, suffix: str) -> None:
        flow = load(DATA / f"rico{suffix}")[7]
        assert flow.request.path == "/sem-resposta"
        assert flow.response is None

    def test_reads_the_server_address(self, suffix: str) -> None:
        form = load(DATA / f"rico{suffix}")[1]
        assert form.server_conn.address == ("exemplo.test", 8080)
        assert form.server_conn.peername == ("93.184.216.34", 8080)

    def test_keeps_a_compressed_body_as_the_wire_bytes(self, suffix: str) -> None:
        response = load(DATA / f"rico{suffix}")[3].response
        assert response is not None
        assert response.headers["Content-Encoding"] == "gzip"
        assert response.raw_content == gzip.compress(LONG_JSON, mtime=0)


@pytest.mark.parametrize("suffix", TEXT_FORMATS)
class DescribeSessionWithBodiesAsRecorded:
    def test_restores_the_exact_bytes_of_every_body(self, suffix: str) -> None:
        flows = load(DATA / f"cru{suffix}")
        loaded = [
            (
                flow.request.path,
                flow.request.content,
                flow.response.content if flow.response else None,
            )
            for flow in flows
        ]
        assert loaded == CRU

    def test_keeps_the_content_encoding_header_consistent_with_the_body(self, suffix: str) -> None:
        flows = load(DATA / f"cru{suffix}")
        compressed, png, request_gzip = flows[0], flows[4], flows[5]
        assert compressed.response is not None and png.response is not None
        assert compressed.response.headers["Content-Encoding"] == "gzip"
        assert gzip.decompress(compressed.response.raw_content or b"") == CITY_JSON
        assert gzip.decompress(png.response.raw_content or b"") == PNG
        assert request_gzip.request.headers["Content-Encoding"] == "gzip"
        assert gzip.decompress(request_gzip.request.raw_content or b"") == CITY_JSON

    def test_keeps_a_body_charles_could_not_decode_as_the_wire_bytes(self, suffix: str) -> None:
        # O Charles 4.6.8 não descomprime zstd, mas marca o corpo como "decoded".
        response = load(DATA / f"cru{suffix}")[9].response
        assert response is not None
        assert response.raw_content == ZSTD

    def test_reads_client_and_server_addresses_and_a_custom_port(self, suffix: str) -> None:
        flow = load(DATA / f"cru{suffix}")[0]
        assert (flow.request.scheme, flow.request.port) == ("https", 8443)
        assert flow.client_conn.peername == ("192.168.0.7", 0)
        assert flow.server_conn.address == ("exemplo.test", 8443)
        assert flow.server_conn.peername == ("93.184.216.34", 8443)

    def test_reads_timestamps_so_durations_come_out_right(self, suffix: str) -> None:
        flow = load(DATA / f"cru{suffix}")[0]
        assert flow.response is not None and flow.response.timestamp_end is not None
        assert flow.request.timestamp_start == pytest.approx(CRU_T0 + 1.120, abs=1e-4)
        assert flow.request.timestamp_end == pytest.approx(CRU_T0 + 1.125, abs=1e-4)
        assert flow.response.timestamp_start == pytest.approx(CRU_T0 + 1.301, abs=1e-4)
        assert flow.response.timestamp_end == pytest.approx(CRU_T0 + 1.341, abs=1e-4)
        total = flow.response.timestamp_end - flow.request.timestamp_start
        assert round(total * 1000) == 221

    def test_loads_a_failed_transaction_without_response(self, suffix: str) -> None:
        flow = load(DATA / f"cru{suffix}")[11]
        assert flow.response is None
        assert flow.request.timestamp_start == pytest.approx(CRU_T0 + 12.1, abs=1e-4)
        assert flow.request.timestamp_end is None


class DescribeCharlesFormats:
    @pytest.mark.parametrize("stem", ["rico", "cru"])
    def test_every_text_format_yields_the_same_flows(self, stem: str) -> None:
        reference = [_snapshot(flow) for flow in load(DATA / f"{stem}.chlsj")]
        for suffix in (".xml", ".trace"):
            assert [_snapshot(flow) for flow in load(DATA / f"{stem}{suffix}")] == reference

    @pytest.mark.parametrize("name", ["sessao.chlsx", "SESSAO.XML", "Sessao.ChlsX"])
    def test_picks_the_xml_reader_by_suffix_ignoring_case(self, tmp_path: Path, name: str) -> None:
        copy = _write(tmp_path / name, (DATA / "rico.xml").read_bytes())
        assert len(load(copy)) == len(RICO)

    def test_reads_the_client_port_when_the_file_has_it(self, tmp_path: Path) -> None:
        session = json.loads((DATA / "cru.chlsj").read_bytes())
        session[0]["clientPort"] = 54321
        flow = load(_write(tmp_path / "porta.chlsj", json.dumps(session).encode()))[0]
        assert flow.client_conn.peername == ("192.168.0.7", 54321)

    def test_moves_http2_pseudo_headers_out_of_the_header_list(self, tmp_path: Path) -> None:
        session = json.loads((DATA / "rico.chlsj").read_bytes())[:1]
        session[0]["request"]["header"]["headers"] = [
            {"name": ":method", "value": "GET"},
            {"name": ":authority", "value": "api.exemplo.test"},
            {"name": "accept", "value": "*/*"},
        ]
        flow = load(_write(tmp_path / "h2.chlsj", json.dumps(session).encode()))[0]
        assert list(flow.request.headers.items(multi=True)) == [("accept", "*/*")]
        assert flow.request.authority == "api.exemplo.test"
        assert flow.request.pretty_host == "api.exemplo.test"

    @pytest.mark.parametrize(
        "name", [f"{stem}{suffix}" for stem in ("rico", "cru") for suffix in TEXT_FORMATS]
    )
    def test_loaded_flows_survive_the_flow_writer(self, name: str) -> None:
        flows = load(DATA / name)
        buffer = io.BytesIO()
        writer = flow_io.FlowWriter(buffer)
        for flow in flows:
            writer.add(flow)
        buffer.seek(0)
        restored = list(flow_io.FlowReader(buffer).stream())
        assert [flow.get_state() for flow in restored] == [flow.get_state() for flow in flows]


class DescribeNativeChls:
    @pytest.mark.skipif(not CHARLES or not Path(CHARLES).exists(), reason="Charles não instalado")
    @pytest.mark.parametrize("stem", ["rico", "cru"])
    def test_converts_with_the_charles_binary(
        self, monkeypatch: pytest.MonkeyPatch, stem: str
    ) -> None:
        monkeypatch.setenv("CHARLES_BIN", str(CHARLES))
        flows = load(DATA / f"{stem}.chls")
        assert [_snapshot(f) for f in flows] == [_snapshot(f) for f in load(DATA / f"{stem}.chlsj")]

    def test_tells_the_user_to_export_when_there_is_no_charles(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setenv("PATH", str(tmp_path))
        monkeypatch.delenv("CHARLES_BIN", raising=False)
        with pytest.raises(ValueError, match=r"HAR ou JSON"):
            load(DATA / "rico.chls")

    @pytest.mark.parametrize("binary", ["false", "true", "/nao/existe/charles"])
    def test_raises_when_the_converter_fails_or_writes_nothing(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, binary: str
    ) -> None:
        monkeypatch.setenv("CHARLES_BIN", shutil.which(binary) or binary)
        monkeypatch.setenv("PATH", str(tmp_path))
        with pytest.raises(ValueError, match=r"HAR ou JSON"):
            load(DATA / "rico.chls")

    def test_prefers_charles_from_the_path(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        fake = tmp_path / "charles"
        fake.write_text('#!/bin/sh\nprintf "[]" > "$3"\n')
        fake.chmod(0o755)
        monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}/usr/bin{os.pathsep}/bin")
        monkeypatch.setenv("CHARLES_BIN", "/nao/existe/charles")
        assert load(DATA / "rico.chls") == []


SAZ_META = b"""<?xml version="1.0" encoding="utf-8"?>
<Session SID="1" BitFlags="59">
  <SessionTimers ClientConnected="2026-11-18T13:10:00.9000000-03:00"
    ClientBeginRequest="2026-11-18T13:10:01.1000000-03:00"
    GotRequestHeaders="2026-11-18T13:10:01.1000000-03:00"
    ClientDoneRequest="2026-11-18T13:10:01.1250000-03:00"
    ServerBeginResponse="2026-11-18T13:10:01.3000000-03:00"
    ServerDoneResponse="2026-11-18T13:10:01.3400000-03:00"
    ClientDoneResponse="2026-11-18T13:10:01.3410000-03:00" />
  <PipeInfo />
  <SessionFlags>
    <SessionFlag N="x-clientport" V="54321" />
    <SessionFlag N="x-clientIP" V="192.168.0.7" />
    <SessionFlag N="x-hostIP" V="93.184.216.34" />
  </SessionFlags>
</Session>"""
SAZ_META_UNFINISHED = b"""<Session SID="4"><SessionTimers
  ClientBeginRequest="2026-11-18T13:10:04.1000000-03:00"
  ClientDoneRequest="2026-11-18T13:10:04.1250000-03:00"
  ServerBeginResponse="0001-01-01T00:00:00" ServerDoneResponse="0001-01-01T00:00:00" />
</Session>"""
SAZ_BINARY = bytes(range(256)) + b"\r\n\r\n" + bytes(range(256))


def _session_archive(path: Path) -> Path:
    return _saz(
        path,
        {
            "_index.htm": b"<html></html>",
            "[Content_Types].xml": b"<Types/>",
            "raw/1_c.txt": b"GET http://exemplo.test/a?x=1 HTTP/1.1\r\nHost: exemplo.test\r\n"
            b"Accept: */*\r\n\r\n",
            "raw/1_s.txt": b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n6\r\nol\xc3\xa1, \r\n6;x=1\r\nmundo!\r\n0\r\n\r\n",
            "raw/1_m.xml": SAZ_META,
            "raw/2_c.txt": b"POST https://exemplo.test:8443/bin HTTP/1.1\r\n"
            b"Host: exemplo.test:8443\r\nContent-Type: application/octet-stream\r\n\r\n"
            + SAZ_BINARY,
            "raw/2_s.txt": b"HTTP/1.1 201 Created\r\nContent-Type: image/png\r\n"
            b"Content-Encoding: gzip\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n"
            + gzip.compress(PNG, mtime=0),
            "raw/2_m.xml": SAZ_META,
            "raw/3_c.txt": b"CONNECT exemplo.test:443 HTTP/1.1\r\nHost: exemplo.test:443\r\n\r\n",
            "raw/3_s.txt": b"HTTP/1.1 200 Connection Established\r\n\r\n",
            "raw/3_m.xml": SAZ_META,
            "raw/04_c.txt": b"GET /so-caminho HTTP/1.1\r\nHost: exemplo.test:8080\r\n\r\n",
            "raw/04_s.txt": b"",
            "raw/04_m.xml": SAZ_META_UNFINISHED,
            "../raw/9_c.txt": b"GET http://fora.test/ HTTP/1.1\r\n\r\n",
        },
    )


class DescribeFiddlerArchive:
    def test_loads_sessions_in_order_skipping_tunnels(self, tmp_path: Path) -> None:
        flows = load(_session_archive(tmp_path / "sessao.saz"))
        assert [(flow.request.method, flow.request.pretty_url) for flow in flows] == [
            ("GET", "http://exemplo.test/a?x=1"),
            ("POST", "https://exemplo.test:8443/bin"),
            ("GET", "http://exemplo.test:8080/so-caminho"),
        ]

    def test_reads_request_and_response_with_exact_headers_and_bodies(self, tmp_path: Path) -> None:
        plain, binary, _ = load(_session_archive(tmp_path / "sessao.saz"))
        assert list(plain.request.headers.items(multi=True)) == [
            ("Host", "exemplo.test"),
            ("Accept", "*/*"),
        ]
        assert plain.request.http_version == "HTTP/1.1"
        assert plain.response is not None and binary.response is not None
        assert (plain.response.status_code, plain.response.reason) == (200, "OK")
        assert binary.request.content == SAZ_BINARY
        assert (binary.request.scheme, binary.request.host, binary.request.port) == (
            "https",
            "exemplo.test",
            8443,
        )
        assert (binary.response.status_code, binary.response.reason) == (201, "Created")
        assert binary.response.raw_content == gzip.compress(PNG, mtime=0)
        assert binary.response.content == PNG
        assert binary.response.headers.get_all("Set-Cookie") == ["a=1", "b=2"]

    def test_removes_chunked_framing_from_the_body(self, tmp_path: Path) -> None:
        response = load(_session_archive(tmp_path / "sessao.saz"))[0].response
        assert response is not None
        assert response.content == "olá, mundo!".encode()

    def test_keeps_a_chunked_body_that_was_already_unframed(self, tmp_path: Path) -> None:
        archive = _saz(
            tmp_path / "decodificada.saz",
            {
                "raw/1_c.txt": b"GET http://exemplo.test/ HTTP/1.1\r\n\r\n",
                "raw/1_s.txt": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nsem quadros",
            },
        )
        response = load(archive)[0].response
        assert response is not None
        assert response.content == b"sem quadros"

    def test_reads_timers_and_addresses_from_the_metadata(self, tmp_path: Path) -> None:
        flow = load(_session_archive(tmp_path / "sessao.saz"))[0]
        assert flow.response is not None
        assert flow.request.timestamp_start == pytest.approx(CRU_T0 + 1.1, abs=1e-4)
        assert flow.request.timestamp_end == pytest.approx(CRU_T0 + 1.125, abs=1e-4)
        assert flow.response.timestamp_start == pytest.approx(CRU_T0 + 1.3, abs=1e-4)
        assert flow.response.timestamp_end == pytest.approx(CRU_T0 + 1.34, abs=1e-4)
        assert flow.client_conn.peername == ("192.168.0.7", 54321)
        assert flow.server_conn.peername == ("93.184.216.34", 80)

    def test_loads_a_session_without_response_or_measured_timers(self, tmp_path: Path) -> None:
        flow = load(_session_archive(tmp_path / "sessao.saz"))[2]
        assert flow.response is None
        assert (flow.request.host, flow.request.port, flow.request.path) == (
            "exemplo.test",
            8080,
            "/so-caminho",
        )
        assert flow.request.timestamp_start == pytest.approx(CRU_T0 + 4.1, abs=1e-4)

    def test_never_extracts_anything_to_disk(self, tmp_path: Path) -> None:
        folder = tmp_path / "pasta"
        folder.mkdir()
        load(_session_archive(folder / "sessao.saz"))
        assert [path.name for path in tmp_path.rglob("*")] == ["pasta", "sessao.saz"]

    def test_refuses_a_member_above_the_size_cap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(charles_io, "MAX_SAZ_MEMBER_BYTES", 300)
        with pytest.raises(ValueError, match="grande demais"):
            load(_session_archive(tmp_path / "sessao.saz"))

    def test_refuses_an_archive_above_the_total_cap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(charles_io, "MAX_SAZ_TOTAL_BYTES", 1000)
        with pytest.raises(ValueError, match="grande demais"):
            load(_session_archive(tmp_path / "sessao.saz"))

    def test_loaded_flows_survive_the_flow_writer(self, tmp_path: Path) -> None:
        flows = load(_session_archive(tmp_path / "sessao.saz"))
        buffer = io.BytesIO()
        for flow in flows:
            flow_io.FlowWriter(buffer).add(flow)
        buffer.seek(0)
        restored = list(flow_io.FlowReader(buffer).stream())
        assert [flow.get_state() for flow in restored] == [flow.get_state() for flow in flows]


XXE = """<?xml version="1.0"?>
<!DOCTYPE charles-session {doctype}>
<charles-session><transaction method="POST" protocol="http" host="exemplo.test" path="/">
<request headers="0" body="0"><headers><first-line>POST / HTTP/1.1</first-line></headers>
<body>&xxe;</body></request><response headers="0" body="0"/></transaction></charles-session>"""

LAUGHS = b"""<?xml version="1.0"?>
<!DOCTYPE charles-session [<!ENTITY a "ha"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;"><!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">]>
<charles-session><transaction method="GET" protocol="http" host="&d;" path="/">
<request headers="0" body="0"/><response headers="0" body="0"/></transaction></charles-session>"""

TRACE_HEAD = b"HTTP-Trace-Version: 1.0\nGenerator: teste\n\n"

MALFORMED: list[tuple[str, bytes]] = [
    ("vazio.chlsj", b""),
    ("objeto.chlsj", b"{}"),
    ("numeros.chlsj", b"[1, 2]"),
    ("sem-campos.chlsj", b'[{"method": "GET"}]'),
    ("binario.chlsj", b"\xff\xfe\x00lixo"),
    ("aninhado.chlsj", b"[" * 100_000),
    (
        "base64.chlsj",
        b'[{"method":"GET","scheme":"http","host":"h","path":"/",'
        b'"request":{"body":{"encoding":"base64","encoded":"@@@"}}}]',
    ),
    (
        "status.chlsj",
        b'[{"method":"GET","scheme":"http","host":"h","path":"/","request":{},'
        b'"response":{"header":{"firstLine":"HTTP/1.1 abc OK","headers":[]}}}]',
    ),
    (
        "tempo.chlsj",
        b'[{"method":"GET","scheme":"http","host":"h","path":"/","request":{},'
        b'"times":{"start":"ontem"}}]',
    ),
    (
        "porta.chlsj",
        b'[{"method":"GET","scheme":"http","host":"h","port":"oitenta","path":"/","request":{}}]',
    ),
    ("vazio.xml", b""),
    ("outra-raiz.xml", b"<outra/>"),
    ("sem-atributos.chlsx", b"<charles-session><transaction/></charles-session>"),
    ("mal-formado.xml", b"<charles-session><transaction></charles-session>"),
    ("risadas.xml", LAUGHS),
    ("vazio.trace", b""),
    ("texto.trace", b"isto nao e um trace\n"),
    ("sem-dois-pontos.trace", TRACE_HEAD + b"Method GET\n"),
    ("sem-host.trace", TRACE_HEAD + b"Method: GET\nFile: /\n"),
    ("trecho-aberto.trace", TRACE_HEAD + b"Method: GET\nHost: h\nRequest-Header:<<FIM\nGET / HT"),
    (
        "cabecalho.trace",
        TRACE_HEAD
        + b"Method: GET\nHost: h\nRequest-Header:<<FIM\nGET / HTTP/1.1\nsem valor\n\nFIM\n",
    ),
    ("texto.saz", b"isto nao e um zip"),
    ("vazio.saz", b""),
]


class DescribeUntrustedInput:
    @pytest.mark.parametrize("name", ["sessao.har", "sessao.txt", "sessao", "sessao.chlsz"])
    def test_refuses_an_unknown_suffix(self, tmp_path: Path, name: str) -> None:
        with pytest.raises(ValueError, match="não suportado"):
            load(_write(tmp_path / name, (DATA / "rico.chlsj").read_bytes()))

    @pytest.mark.parametrize("name", ["falta.chlsj", "falta.xml", "falta.trace", "falta.saz"])
    def test_raises_value_error_for_a_missing_file(self, tmp_path: Path, name: str) -> None:
        with pytest.raises(ValueError, match=name):
            load(tmp_path / name)

    @pytest.mark.parametrize(("name", "content"), MALFORMED, ids=[name for name, _ in MALFORMED])
    def test_raises_value_error_for_malformed_content(
        self, tmp_path: Path, name: str, content: bytes
    ) -> None:
        with pytest.raises(ValueError, match="Não foi possível ler"):
            load(_write(tmp_path / name, content))

    @pytest.mark.parametrize("name", ["rico.chlsj", "rico.xml", "cru.chlsj", "cru.xml"])
    def test_raises_value_error_for_a_file_cut_in_half(self, tmp_path: Path, name: str) -> None:
        content = (DATA / name).read_bytes()
        with pytest.raises(ValueError, match="Não foi possível ler"):
            load(_write(tmp_path / name, content[: len(content) // 2]))

    @pytest.mark.parametrize("name", ["rico.trace", "cru.trace"])
    def test_raises_value_error_for_a_trace_cut_inside_a_body(
        self, tmp_path: Path, name: str
    ) -> None:
        content = (DATA / name).read_bytes()
        with pytest.raises(ValueError, match="Não foi possível ler"):
            load(_write(tmp_path / name, content[: content.rindex(b"--EOF-")]))

    @pytest.mark.parametrize(
        "name", [f"{stem}{suffix}" for stem in ("rico", "cru") for suffix in TEXT_FORMATS]
    )
    def test_never_leaks_another_exception_wherever_the_file_is_cut(
        self, tmp_path: Path, name: str
    ) -> None:
        content = (DATA / name).read_bytes()
        for cut in range(0, len(content), 97):
            try:
                load(_write(tmp_path / name, content[:cut]))
            except ValueError:
                continue

    def test_raises_value_error_for_a_truncated_archive(self, tmp_path: Path) -> None:
        content = _session_archive(tmp_path / "inteira.saz").read_bytes()
        for cut in range(0, len(content), 53):
            with pytest.raises(ValueError, match="Não foi possível ler"):
                load(_write(tmp_path / "cortada.saz", content[:cut]))

    def test_raises_value_error_for_an_archive_without_sessions(self, tmp_path: Path) -> None:
        archive = _saz(tmp_path / "outro.saz", {"leia-me.txt": b"oi", "raw/nota.txt": b"oi"})
        with pytest.raises(ValueError, match="raw/"):
            load(archive)

    @pytest.mark.parametrize(
        "request_head",
        [b"", b"GET\r\n\r\n", b"GET nada-de-url HTTP/1.1\r\n\r\n", b"GET http:// HTTP/1.1\r\n\r\n"],
    )
    def test_raises_value_error_for_a_bad_request_in_an_archive(
        self, tmp_path: Path, request_head: bytes
    ) -> None:
        with pytest.raises(ValueError, match="Não foi possível ler"):
            load(_saz(tmp_path / "ruim.saz", {"raw/1_c.txt": request_head}))

    def test_refuses_xml_that_declares_an_external_entity(self, tmp_path: Path) -> None:
        secret = _write(tmp_path / "segredo.txt", b"ULTRASSECRETO")
        doctype = f'[<!ENTITY xxe SYSTEM "{secret.as_uri()}">]'
        with pytest.raises(ValueError, match="entidades") as failure:
            load(_write(tmp_path / "xxe.xml", XXE.format(doctype=doctype).encode()))
        assert "ULTRASSECRETO" not in str(failure.value)

    def test_does_not_fetch_an_external_dtd(self, tmp_path: Path) -> None:
        dtd = _write(tmp_path / "externo.dtd", b'<!ENTITY xxe "ULTRASSECRETO">')
        doctype = f'SYSTEM "{dtd.as_uri()}"'
        flow = load(_write(tmp_path / "dtd.xml", XXE.format(doctype=doctype).encode()))[0]
        assert flow.request.content == b""

    def test_does_not_resolve_entities_in_fiddler_metadata(self, tmp_path: Path) -> None:
        secret = _write(tmp_path / "segredo.txt", b"ULTRASSECRETO")
        meta = f'<!DOCTYPE Session [<!ENTITY xxe SYSTEM "{secret.as_uri()}">]><Session/>'
        archive = _saz(
            tmp_path / "xxe.saz",
            {"raw/1_c.txt": b"GET http://h/ HTTP/1.1\r\n\r\n", "raw/1_m.xml": meta.encode()},
        )
        with pytest.raises(ValueError, match="entidades"):
            load(archive)

    def test_opens_no_connection_for_the_dtd_charles_points_to(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse(*_: object, **__: object) -> None:
            raise AssertionError("tentou usar a rede")

        monkeypatch.setattr(socket.socket, "connect", refuse)
        monkeypatch.setattr(socket, "getaddrinfo", refuse)
        assert b"charlesproxy.com/dtd" in (DATA / "rico.xml").read_bytes()
        assert len(load(DATA / "rico.xml")) == len(RICO)


class DescribeExportCsv:
    def _rows(self, flows: list[http.HTTPFlow], tmp_path: Path) -> list[list[str]]:
        target = tmp_path / "resumo.csv"
        export_csv(flows, target)
        with target.open(newline="", encoding="utf-8") as file:
            return list(csv.reader(file))

    def test_writes_a_header_and_one_row_per_flow(self, tmp_path: Path) -> None:
        flows = load(DATA / "cru.chlsj")
        rows = self._rows(flows, tmp_path)
        assert rows[0] == list(CSV_COLUMNS)
        assert len(rows) == len(flows) + 1
        assert all(len(row) == len(CSV_COLUMNS) for row in rows)

    def test_summarises_a_complete_flow(self, tmp_path: Path) -> None:
        flows = load(DATA / "cru.chlsj")
        response = flows[0].response
        assert response is not None
        row = dict(zip(CSV_COLUMNS, self._rows(flows, tmp_path)[1], strict=True))
        started = datetime.fromisoformat(row.pop("Início")).timestamp()
        assert started == pytest.approx(CRU_T0 + 1.120, abs=1e-3)
        request_head = b"GET /gzip?q=caf%C3%A9&n=2 HTTP/1.1\r\nHost: exemplo.test\r\n\r\n"
        response_head = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n\r\n"
        )
        assert row == {
            "URL": "https://exemplo.test/gzip?q=caf%C3%A9&n=2",
            "Status": "200",
            "Método": "GET",
            "Protocolo": "HTTP/1.1",
            "Tipo de conteúdo": "application/json",
            "Cliente": "192.168.0.7",
            "Servidor": "93.184.216.34:8443",
            "Duração (ms)": "221",
            "Latência (ms)": "176",
            "Cabeçalhos req. (bytes)": str(len(request_head)),
            "Corpo req. (bytes)": "0",
            "Cabeçalhos resp. (bytes)": str(len(response_head)),
            "Corpo resp. (bytes)": str(len(response.raw_content or b"")),
        }

    def test_counts_the_request_body(self, tmp_path: Path) -> None:
        flows = load(DATA / "cru.chlsj")
        row = dict(zip(CSV_COLUMNS, self._rows(flows, tmp_path)[7], strict=True))
        assert (row["Método"], row["Corpo req. (bytes)"]) == ("POST", str(len(MULTIPART)))

    def test_leaves_response_columns_blank_without_response(self, tmp_path: Path) -> None:
        flows = load(DATA / "cru.chlsj")
        row = dict(zip(CSV_COLUMNS, self._rows(flows, tmp_path)[12], strict=True))
        assert row["URL"] == "http://exemplo.test/falhou"
        blank = ["Status", "Tipo de conteúdo", "Cliente", "Duração (ms)", "Latência (ms)"]
        blank += ["Cabeçalhos resp. (bytes)", "Corpo resp. (bytes)"]
        assert [row[column] for column in blank] == [""] * len(blank)
        assert row["Servidor"] == "exemplo.test:80"

    def test_exports_flows_captured_live(self, tmp_path: Path) -> None:
        row = dict(zip(CSV_COLUMNS, self._rows([tflow.tflow(resp=True)], tmp_path)[1], strict=True))
        assert (row["URL"], row["Status"], row["Método"]) == (
            "http://address:22/path",
            "200",
            "GET",
        )
        assert (row["Cliente"], row["Servidor"]) == ("127.0.0.1:22", "192.168.0.1:22")

    def test_neutralises_cells_a_spreadsheet_would_run_as_formulas(self, tmp_path: Path) -> None:
        flow = tflow.tflow(resp=True)
        assert flow.response is not None
        flow.response.headers["Content-Type"] = '=HYPERLINK("http://mal.test")'
        row = dict(zip(CSV_COLUMNS, self._rows([flow], tmp_path)[1], strict=True))
        assert row["Tipo de conteúdo"] == '\'=HYPERLINK("http://mal.test")'
