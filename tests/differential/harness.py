"""Bancada diferencial: cliente -> (Charles | Alfândega) -> servidores de origem locais.

Cada `Scenario` é uma configuração (`Settings`) mais uma lista de casos. O Charles leva
segundos para subir, então um cenário inteiro roda numa única subida: os casos se isolam
uns dos outros por prefixo de caminho ou por host.
"""

from __future__ import annotations

import contextlib
import gzip
import http.client
import http.server
import os
import shutil
import signal
import socket
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest

from alfandega.core.settings import Settings
from tests.proxy.conftest import Origin, Proxy

from .charles_config import scenario_config

CHARLES_BIN_ENV = "CHARLES_BIN"
CHARLES_CONFIG_ENV = "CHARLES_BASE_CONFIG"
FORBIDDEN_PORTS = frozenset({8888, 8889})  # o Charles de verdade do usuário pode estar aí
STARTUP_TIMEOUT_S = 60
READY_LINE = "CharlesContext                       Ready"
CLIENT_TIMEOUT_S = 10

# Ruído de cada proxy que não diz nada sobre as ferramentas: gestão de conexão e datas.
NOISE_HEADERS = frozenset(
    {"via", "proxy-connection", "connection", "keep-alive", "date", "transfer-encoding"}
)

Headers = tuple[tuple[str, str], ...]


def charles_paths() -> tuple[Path, Path] | None:
    """(lançador do Charles, configuração base) vindos do ambiente; None se faltar algum."""
    binary, config = os.environ.get(CHARLES_BIN_ENV), os.environ.get(CHARLES_CONFIG_ENV)
    if not binary or not config:
        return None
    return Path(binary), Path(config)


requires_charles = pytest.mark.skipif(
    charles_paths() is None,
    reason=f"defina {CHARLES_BIN_ENV} e {CHARLES_CONFIG_ENV} para comparar com o Charles",
)


def free_port() -> int:
    while True:
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
        if port not in FORBIDDEN_PORTS:
            return port


# --- O que se envia e o que se observa ------------------------------------------------


@dataclass(frozen=True)
class Reply:
    """O que o servidor de origem responde."""

    status: int = 200
    reason: str = "OK"
    headers: Headers = (
        ("Content-Type", "application/json"),
        ("ETag", '"v1"'),
        ("Set-Cookie", "sessao=1"),
    )
    body: bytes = b'{"ok":true}'
    gzipped: bool = False


@dataclass(frozen=True)
class Call:
    """Uma requisição do cliente.

    `url` aceita {a} e {b} (host:porta das duas origens) e {port_a} e {port_b}.
    """

    url: str
    method: str = "GET"
    headers: Headers = ()
    body: bytes = b""
    reply: Reply = Reply()


@dataclass(frozen=True)
class Seen:
    """Requisição como chegou a uma origem."""

    origin: str
    method: str
    path: str
    headers: Headers
    body: bytes


@dataclass(frozen=True)
class Got:
    """Resposta como chegou ao cliente; `dropped` quando a conexão caiu sem resposta."""

    status: int = 0
    reason: str = ""
    headers: Headers = ()
    body: bytes = b""
    dropped: str = ""


@dataclass(frozen=True)
class Exchange:
    seen: tuple[Seen, ...]
    got: Got


def _plain(headers: Headers, extra_noise: frozenset[str] = frozenset()) -> list[tuple[str, str]]:
    return sorted(
        (name.lower(), value)
        for name, value in headers
        if name.lower() not in NOISE_HEADERS | extra_noise
    )


def observable(exchange: Exchange, ignoring: frozenset[str] = frozenset()) -> dict[str, Any]:
    """A parte de uma troca que os dois proxies deveriam produzir igual."""
    got = exchange.got
    body = got.body
    if dict(_plain(got.headers)).get("content-encoding") == "gzip":
        # Cada proxy recomprime do seu jeito: compara-se o conteúdo, não os bytes do gzip.
        with contextlib.suppress(OSError, EOFError):
            body = b"gunzip:" + gzip.decompress(body)
    return {
        "origin": [
            {
                "origin": seen.origin,
                "method": seen.method,
                "path": seen.path,
                "headers": _plain(seen.headers),
                "body": seen.body,
            }
            for seen in exchange.seen
        ],
        "client": {"dropped": True}
        if got.dropped
        else {
            "status": got.status,
            "reason": got.reason,
            "headers": _plain(got.headers, ignoring),
            "body": body,
        },
    }


View = Callable[[Exchange], Any]
"""O recorte de uma troca que um caso compara entre os dois proxies."""


def ignoring(*headers: str) -> View:
    """Tudo, menos estes cabeçalhos da resposta (diferença já coberta por outro caso)."""
    return lambda exchange: observable(exchange, frozenset(headers))


def without_host_port(exchange: Exchange) -> dict[str, Any]:
    """Tudo, mas com o Host que a origem recebeu sem a porta.

    Depois de uma regra Host ou URL o Charles manda o Host sem a porta, mesmo fora da
    padrão; um caso próprio registra essa diferença e os demais não tropeçam nela.
    """
    seen = tuple(
        replace(
            item,
            headers=tuple(
                (name, value.rsplit(":", 1)[0] if name.lower() == "host" else value)
                for name, value in item.headers
            ),
        )
        for item in exchange.seen
    )
    return observable(replace(exchange, seen=seen))


def routing(exchange: Exchange) -> dict[str, Any]:
    """Só o destino: que origem recebeu que caminho e que status (ou queda) o cliente viu."""
    got = exchange.got
    return {
        "origin": [(seen.origin, seen.method, seen.path) for seen in exchange.seen],
        "client": "dropped" if got.dropped else got.status,
    }


def request_header(name: str) -> View:
    """Só os valores de um cabeçalho da requisição, como chegaram à origem."""
    return lambda exchange: [
        [value for header, value in seen.headers if header.lower() == name]
        for seen in exchange.seen
    ]


@dataclass(frozen=True)
class Case:
    id: str
    calls: tuple[Call, ...]
    differs: str = ""
    """Preenchido quando os dois proxies divergem: o que o Charles faz vs o Alfândega."""
    view: View = observable


@dataclass(frozen=True)
class Env:
    """O que só existe em tempo de execução e a configuração precisa conhecer."""

    port_a: int
    port_b: int
    files: Path

    @property
    def a(self) -> str:
        return f"127.0.0.1:{self.port_a}"

    @property
    def b(self) -> str:
        return f"127.0.0.1:{self.port_b}"


@dataclass(frozen=True)
class Scenario:
    name: str
    settings: Callable[[Env], Settings]
    cases: tuple[Case, ...]
    files: tuple[tuple[str, bytes], ...] = ()
    """Arquivos (caminho relativo, conteúdo) criados em Env.files, para o Map Local."""

    def differing(self, reasons: dict[str, str]) -> Scenario:
        """O mesmo cenário, com os casos de `reasons` marcados como divergência conhecida."""
        unknown = reasons.keys() - {case.id for case in self.cases}
        if unknown:
            raise ValueError(f"casos inexistentes em {self.name}: {sorted(unknown)}")
        cases = tuple(replace(case, differs=reasons.get(case.id, "")) for case in self.cases)
        return replace(self, cases=cases)

    def case(self, case_id: str) -> Case:
        return next(case for case in self.cases if case.id == case_id)

    def params(self, prefix: str = "") -> list[Any]:
        """Um parâmetro do pytest por caso; os que divergem levam xfail estrito."""
        return [
            pytest.param(
                case.id,
                id=case.id,
                marks=[pytest.mark.xfail(strict=True, reason=case.differs)] if case.differs else [],
            )
            for case in self.cases
            if case.id.startswith(prefix)
        ]


# --- Origens ---------------------------------------------------------------------------


class _Scripted(Origin):
    """Origem que responde o que o caso mandar e guarda os cabeçalhos como chegaram."""

    name = ""
    reply = Reply()
    seen: list[Seen]  # atribuído por subclasse em origin_server: uma lista por origem

    def _handle(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.seen.append(
            Seen(self.name, self.command, self.path, tuple(self.headers.items()), body)
        )
        reply = self.reply
        content = gzip.compress(reply.body, mtime=0) if reply.gzipped else reply.body
        self.send_response(reply.status, reply.reason)
        for name, value in reply.headers:
            self.send_header(name, value)
        if reply.gzipped:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _handle


@contextlib.contextmanager
def origin_server(name: str) -> Iterator[tuple[int, type[_Scripted]]]:
    handler = type(f"Origin{name.upper()}", (_Scripted,), {"name": name, "seen": []})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_port, handler
    finally:
        server.shutdown()
        server.server_close()


# --- Cliente ---------------------------------------------------------------------------


def send(proxy_port: int, call: Call, env: Env) -> Got:
    url = call.url.format(a=env.a, b=env.b, port_a=env.port_a, port_b=env.port_b)
    connection = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=CLIENT_TIMEOUT_S)
    try:
        connection.putrequest(call.method, url, skip_host=True, skip_accept_encoding=True)
        sent = {name.lower() for name, _ in call.headers}
        if "host" not in sent:
            connection.putheader("Host", url.split("/")[2])
        for name, value in call.headers:
            connection.putheader(name, value)
        if call.body or call.method in ("POST", "PUT"):
            connection.putheader("Content-Length", str(len(call.body)))
        connection.endheaders(call.body)
        response = connection.getresponse()
        return Got(response.status, response.reason, tuple(response.getheaders()), response.read())
    except (http.client.HTTPException, OSError) as error:
        return Got(dropped=type(error).__name__)
    finally:
        connection.close()


# --- Charles ---------------------------------------------------------------------------


class Charles:
    """Um Charles sem interface, ouvindo numa porta livre, com a configuração do cenário."""

    def __init__(self, binary: Path, base_config: Path, workdir: Path, settings: Settings) -> None:
        self.port = free_port()
        self._config = workdir / "charles.config"
        self._log = workdir / "charles.log"
        # A configuração leva o registro do usuário: só o dono lê, e some no stop().
        self._config.touch(mode=0o600)
        self._config.write_text(
            scenario_config(base_config.read_text(encoding="utf-8"), self.port, settings),
            encoding="utf-8",
        )
        self._home = workdir / "home"
        self._home.mkdir()
        with self._log.open("wb") as log:
            self._process = subprocess.Popen(
                [str(binary), "-headless", "-config", str(self._config)],
                stdout=log,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                start_new_session=True,  # o lançador é um bash: mata-se o grupo todo
                # O Charles grava ~/.charles/profiles ao sair: o "home" dele vai para o
                # diretório do cenário, para nunca tocar no do usuário.
                env={**os.environ, "JAVA_TOOL_OPTIONS": f"-Duser.home={self._home}"},
            )
        try:
            self._wait_until_ready()
        except BaseException:
            self.stop()
            raise

    def _wait_until_ready(self) -> None:
        deadline = time.monotonic() + STARTUP_TIMEOUT_S
        while time.monotonic() < deadline:
            log = self._log.read_text(errors="replace")
            if "Error loading" in log:
                # Sem a configuração ele subiria na 8888 com o padrão: melhor nem esperar.
                raise RuntimeError("o Charles não leu a configuração gerada")
            if self._process.poll() is not None:
                raise RuntimeError(f"o Charles saiu com código {self._process.returncode}")
            # A porta abre antes de as ferramentas carregarem: só o "Ready" do log garante
            # que Rewrite, Map etc. já estão valendo.
            if READY_LINE in log:
                with socket.create_connection(("127.0.0.1", self.port), timeout=5):
                    return
            time.sleep(0.05)
        raise RuntimeError("o Charles não ficou pronto a tempo")

    def stop(self) -> None:
        # SIGKILL de propósito: saindo normalmente ele regrava a configuração e o perfil.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self._process.pid, signal.SIGKILL)
        self._process.wait()
        # Nada com o registro do usuário fica para trás: nem a configuração gerada, nem o
        # backup dela que o Charles grava no "home", nem a linha "Registered to" do log.
        self._config.unlink(missing_ok=True)
        shutil.rmtree(self._home, ignore_errors=True)
        log = self._log.read_text(errors="replace").splitlines()
        self._log.write_text("\n".join(line for line in log if "Registered" not in line))


# --- Bancada ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Outcome:
    """As trocas de um caso (uma por Call) em cada proxy."""

    charles: tuple[Exchange, ...]
    alfandega: tuple[Exchange, ...]


@dataclass
class Lab:
    binary: Path
    base_config: Path
    workdir: Path
    _outcomes: dict[str, dict[str, Outcome]] = field(default_factory=dict)

    def run(self, scenario: Scenario) -> dict[str, Outcome]:
        """Roda o cenário nos dois proxies (uma vez só por sessão de testes)."""
        if scenario.name not in self._outcomes:
            self._outcomes[scenario.name] = self._run(scenario)
        return self._outcomes[scenario.name]

    def _run(self, scenario: Scenario) -> dict[str, Outcome]:
        workdir = self.workdir / scenario.name
        files = workdir / "files"
        files.mkdir(parents=True)
        for relative, content in scenario.files:
            (files / relative).parent.mkdir(parents=True, exist_ok=True)
            (files / relative).write_bytes(content)
        with origin_server("a") as (port_a, origin_a), origin_server("b") as (port_b, origin_b):
            env = Env(port_a, port_b, files)
            settings = scenario.settings(env)
            origins = (origin_a, origin_b)

            def exchanges(proxy_port: int) -> dict[str, tuple[Exchange, ...]]:
                return {
                    case.id: tuple(_exchange(proxy_port, call, env, origins) for call in case.calls)
                    for case in scenario.cases
                }

            alfandega = Proxy()
            try:
                alfandega.engine.apply_settings(settings)
                through_alfandega = exchanges(alfandega.port)
            finally:
                alfandega.engine.stop()
            charles = Charles(self.binary, self.base_config, workdir, settings)
            try:
                through_charles = exchanges(charles.port)
            finally:
                charles.stop()
        return {
            case.id: Outcome(through_charles[case.id], through_alfandega[case.id])
            for case in scenario.cases
        }


def _exchange(
    proxy_port: int, call: Call, env: Env, origins: tuple[type[_Scripted], ...]
) -> Exchange:
    for origin in origins:
        origin.seen.clear()
        origin.reply = call.reply
    got = send(proxy_port, call, env)
    return Exchange(tuple(seen for origin in origins for seen in origin.seen), got)


def views(scenario: Scenario, case_id: str, exchanges: tuple[Exchange, ...]) -> list[Any]:
    view = scenario.case(case_id).view
    return [view(exchange) for exchange in exchanges]


def assert_same(lab: Lab, scenario: Scenario, case_id: str) -> None:
    """Os dois proxies produziram o mesmo resultado observável neste caso."""
    outcome = lab.run(scenario)[case_id]
    assert views(scenario, case_id, outcome.alfandega) == views(scenario, case_id, outcome.charles)
