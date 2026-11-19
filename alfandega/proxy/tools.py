"""Ferramentas do Charles que o mitmproxy não traz prontas, como um addon só.

Controle de acesso, Block/Allow List, Map Remote, Map Local, Rewrite, DNS Spoofing,
No Caching, Block Cookies, Client Process, Mirror e Throttle.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import mimetypes
import random
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Literal
from urllib.parse import unquote, urlsplit, urlunsplit

from mitmproxy import connection, ctx, http
from mitmproxy.net.http import http1
from mitmproxy.net.http import url as url_parser
from mitmproxy.proxy import mode_specs, server_hooks
from mitmproxy_rs.dns import DnsResolver

from ..core import paths
from ..core.location import (
    DEFAULT_PORTS,
    Target,
    any_matches,
    tail_after_folder,
    wildcard_matches,
)
from ..core.settings import (
    CertificateEntry,
    LocalMap,
    NetworkProfile,
    RemoteMap,
    ReverseProxy,
    RewriteSet,
    Settings,
)
from ..i18n import tr
from . import certificates, rewrite, routing, throttle
from .client_process import process_of_local_port
from .remote_control import is_control
from .rewrite import target_of
from .routing import Routing
from .upstream_relay import Relay

log = logging.getLogger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _certificate_files(
    entries: tuple[CertificateEntry, ...],
) -> list[certificates.CertificateFile]:
    return [certificates.CertificateFile(e.host, e.path, e.password) for e in entries]


def validate(settings: Settings) -> list[Network]:
    """Levanta ValueError se algo não puder ser aplicado. Devolve as redes liberadas."""
    for spoof in settings.dns_spoofing.items:
        try:
            ipaddress.ip_address(spoof.address.strip())
        except ValueError:
            raise ValueError(
                tr("DNS Spoofing com IP inválido: {spoof}").format(spoof=spoof)
            ) from None
        if not spoof.host.strip():
            raise ValueError(tr("DNS Spoofing sem host"))
    for remote in settings.map_remote.items:
        if remote.destination.port and not remote.destination.port.isdigit():
            raise ValueError(
                tr("Map Remote com porta de destino inválida: {remote}").format(remote=remote)
            )
    for rule_set in settings.rewrite.sets:
        for rule in rule_set.rules:
            rewrite.validate(rule)
    routing.validate(settings.proxy.external)
    for server in settings.proxy.dns_servers:
        if not _is_ip(server.strip()):
            raise ValueError(
                tr("Servidor DNS inválido (use o IP): {server!r}").format(server=server)
            )
    try:
        return [
            ipaddress.ip_network(network.strip(), strict=False)
            for network in settings.proxy.allowed_clients
        ]
    except ValueError as error:
        raise ValueError(tr("Controle de acesso inválido: {error}").format(error=error)) from None


def map_remote(rule: RemoteMap, request: http.Request, target: Target) -> bool:
    """Redireciona a requisição se ela casar com a origem. Devolve se casou.

    Segue o Charles: o caminho de destino entra como está e, se o último trecho da origem
    tem curinga, recebe no fim o que a requisição traz depois da pasta da origem; a query
    do destino é somada à original; porta de destino vazia mantém a da requisição.
    """
    if not rule.source.matches(target):
        return False
    destination, host_header = rule.destination, request.host_header
    previous_scheme = request.scheme
    if destination.protocol:
        request.scheme = destination.protocol
    if destination.host:
        request.host = destination.host
    if destination.port:
        request.port = int(destination.port)
    elif request.port == DEFAULT_PORTS.get(previous_scheme):
        # Só a porta padrão acompanha a troca de protocolo (80 vira 443); outra fica.
        request.port = DEFAULT_PORTS.get(request.scheme, request.port)
    path = target.path
    if destination.path:
        # O Charles mandaria o `*` final do destino ao servidor como texto; aqui ele sai.
        path = destination.path.rstrip("*") + (tail_after_folder(rule.source.path, path) or "")
    query = "&".join(part for part in (target.query, destination.query) if part)
    request.path = f"{path}?{query}" if query else path
    if rule.preserve_host and host_header:
        request.host_header = host_header
    return True


def _existing(root: Path, relative: str, case_sensitive: bool) -> Path | None:
    """O arquivo `relative` dentro de `root`, ou None; pode procurar sem diferenciar maiúsculas."""
    current = root
    for part in PurePosixPath(relative).parts:
        exact = current / part
        if exact.exists():
            current = exact
        elif case_sensitive or not current.is_dir():
            return None
        else:
            matches = [entry for entry in current.iterdir() if entry.name.lower() == part.lower()]
            if not matches:
                return None
            current = matches[0]
    return current if current.is_file() else None


def local_file(rule: LocalMap, target: Target) -> Path | None:
    """Arquivo local que responde a esta requisição, ou None para seguir ao servidor.

    Como no Charles, uma pasta nunca responde (não há index.html implícito) e o caminho
    dentro da pasta mapeada é o que vem depois da pasta da origem.
    """
    if not rule.source.matches(target):
        return None
    root = Path(rule.local_path).expanduser()
    if not root.is_dir():
        return root if root.is_file() else None
    tail = tail_after_folder(rule.source.path, target.path)
    relative = unquote(PurePosixPath(target.path).name if tail is None else tail)
    # O caminho vem da rede: nada de ".." (nem para voltar a um arquivo de dentro da pasta).
    if ".." in PurePosixPath(relative).parts or relative.startswith("/"):
        log.warning("Map Local recusou o caminho %s", target.path)
        return None
    found = _existing(root, relative, rule.case_sensitive)
    if found is None or not found.resolve().is_relative_to(root.resolve()):
        return None  # inclui link simbólico que aponta para fora da pasta
    return found


def rewrite_redirect(
    location: str, destination_url: str, client_scheme: str, client_host: str
) -> str:
    """Um Location que aponta para o destino do proxy reverso passa a apontar para o proxy."""
    parts, destination = urlsplit(location), urlsplit(destination_url)
    if parts.scheme not in DEFAULT_PORTS or (parts.hostname or "").lower() != destination.hostname:
        return location
    port = parts.port or DEFAULT_PORTS[parts.scheme]
    if (parts.scheme, port) != (destination.scheme, destination.port):
        return location
    return urlunsplit((client_scheme, client_host, parts.path, parts.query, parts.fragment))


def mirror_path(root: Path, request: http.Request) -> Path:
    """Arquivo de espelho em root/host/caminho. ValueError se escapar de root."""

    def safe(part: str) -> str:
        part = part.replace("/", "_").replace("\x00", "_")
        return "_" if part in ("", ".", "..") else part

    # O Host e o caminho vêm da rede: nada de "..", "/" embutido ou nomes vazios.
    parts = [safe(part) for part in request.path_components if part not in ("", ".", "..")]
    path, _, query = request.path.partition("?")
    if path.endswith("/") or not parts:
        parts.append("index")
    if query:
        parts[-1] = safe(f"{parts[-1]}?{query}")
    target = root.joinpath(safe(request.pretty_host), *parts)
    if not target.resolve().is_relative_to(root.resolve()):
        raise ValueError(tr("Caminho de espelho fora da pasta: {target}").format(target=target))
    return target


class Tools:
    def __init__(
        self,
        on_client_refused: Callable[[str], object] = lambda address: None,
        chance: random.Random | None = None,
    ) -> None:
        """`on_client_refused` recebe o IP de cada máquina barrada pelo controle de acesso;
        `chance` é o sorteio do Throttle (fixe a semente nos testes)."""
        self.settings = Settings()
        self.client_certificates = certificates.ClientCertificates()
        self.relay = Relay()
        """Saída por NTLM, SOCKS ou direto quando o mitmproxy está no modo upstream."""
        self.routing = Routing()
        """Addon à parte: precisa rodar depois do TlsConfig do mitmproxy."""
        self.server_certificates: list[str] = []
        """Valores da opção `certs` do mitmproxy, já com os PKCS#12 abertos."""
        self._on_client_refused = on_client_refused
        self._chance = chance or random.Random()
        # Para onde vai, agora, cada conexão de cliente: o Throttle por host depende disso.
        self._targets: dict[str, Target] = {}
        self._allowed_networks: list[Network] = []
        self._processes: dict[str, str | None] = {}
        self._resolvers: dict[tuple[str, ...], DnsResolver] = {}
        # Host que o cliente mandou a cada proxy reverso, para reescrever redirecionamentos.
        self._client_hosts: dict[str, str] = {}
        # Conjuntos de Rewrite que valeram na requisição de cada flow em andamento.
        self._rewrite_sets: dict[str, tuple[RewriteSet, ...]] = {}

    def apply(self, settings: Settings) -> None:
        """Troca as configurações. Levanta ValueError (sem efeito) se inválidas."""
        allowed_networks = validate(settings)
        server_certificates = certificates.server_certificate_options(
            _certificate_files(settings.ssl.server_certificates), paths.certificate_cache()
        )
        self.client_certificates.configure_entries(
            _certificate_files(settings.ssl.client_certificates)
        )
        self.routing.apply(settings.proxy.external, self.relay)
        self._allowed_networks = allowed_networks
        self.server_certificates = server_certificates
        self.settings = settings

    # --- hooks do mitmproxy ---------------------------------------------------

    def client_connected(self, client: connection.Client) -> None:
        address = ipaddress.ip_address(client.peername[0].split("%")[0])
        mapped = getattr(address, "ipv4_mapped", None) or address
        if mapped.is_loopback or any(mapped in network for network in self._allowed_networks):
            self._pace_connection(client, client, "down")
            return
        client.error = tr("bloqueado pelo controle de acesso")
        self._on_client_refused(str(mapped))
        log.warning(
            "Conexão de %s recusada. Para liberar, adicione o IP em "
            "Configurações › Proxy › Controle de acesso.",
            mapped,
        )

    def client_disconnected(self, client: connection.Client) -> None:
        self._processes.pop(client.id, None)
        self._targets.pop(client.id, None)

    def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
        self.routing.socks_client_connection(data)

    def server_connected(self, data: server_hooks.ServerConnectionHookData) -> None:
        self._pace_connection(data.client, data.server, "up")

    def http_connect_upstream(self, flow: http.HTTPFlow) -> None:
        self.routing.tunnel_to_upstream(flow)

    async def http_connect(self, flow: http.HTTPFlow) -> None:
        # Túnel HTTPS: bloquear e redirecionar aqui vale mesmo sem interceptar o SSL.
        self._targets[flow.client_conn.id] = target_of(flow.request)
        if not self._block(flow, target_of(flow.request)):
            await self._choose_address(flow.request)
            self.routing.tunnel(flow)

    async def request(self, flow: http.HTTPFlow) -> None:
        if is_control(flow):
            return
        settings, request = self.settings, flow.request
        self._reverse_request(flow)
        target = target_of(request)
        if self._block(flow, target):
            return
        # Como no Charles, cada ferramenta compara com a URL como a anterior a deixou.
        if settings.map_remote.enabled:
            for remote in settings.map_remote.items:
                if remote.enabled and map_remote(remote, request, target):
                    break
        if settings.map_local.enabled:
            self._serve_local_file(flow, target_of(request))
        self._rewrite_sets[flow.id] = rewrite.rewrite_request(settings.rewrite, flow)
        target = self._targets[flow.client_conn.id] = target_of(request)
        await self._choose_address(request)
        self.routing.plain_request(flow)
        if settings.no_caching.covers(target):
            request.headers.pop("if-modified-since", None)
            request.headers.pop("if-none-match", None)
            # Como o Charles: acrescenta, sem apagar o que o cliente mandou.
            request.headers.add("pragma", "no-cache")
            request.headers.add("cache-control", "no-cache")
        if settings.block_cookies.covers(target):
            request.headers.pop("cookie", None)
        if settings.client_process.covers(target) and not flow.comment:
            flow.comment = await self._client_process(flow.client_conn)
        if settings.throttle.covers(target):
            await self._throttle_request(flow)

    async def response(self, flow: http.HTTPFlow) -> None:
        settings, response = self.settings, flow.response
        if response is None or is_control(flow):
            return
        self._reverse_response(flow, response)
        rewrite.rewrite_response(settings.rewrite, flow, self._rewrite_sets.pop(flow.id, None))
        target = target_of(flow.request)
        if settings.no_caching.covers(target):
            for name in ("expires", "last-modified", "etag"):
                response.headers.pop(name, None)
            response.headers["expires"] = "0"
            response.headers.add("cache-control", "no-cache")
        if settings.block_cookies.covers(target):
            response.headers.pop("set-cookie", None)
        if settings.mirror.covers(target) and settings.mirror.directory:
            self._mirror(flow.request, response)
        if settings.throttle.covers(target):
            size = len(http1.assemble_response_head(response)) + len(response.raw_content or b"")
            if not throttle.message_survives(
                size, self._profile().reliability_percent, self._chance
            ):
                flow.kill()  # a conexão "caiu" no meio da resposta

    def error(self, flow: http.HTTPFlow) -> None:
        self._rewrite_sets.pop(flow.id, None)
        self._client_hosts.pop(flow.id, None)

    # --- ferramentas ------------------------------------------------------------

    def _reverse_entry(self, flow: http.HTTPFlow) -> ReverseProxy | None:
        """O proxy reverso (das configurações) pelo qual este flow entrou, se houver."""
        mode = flow.client_conn.proxy_mode
        if not isinstance(mode, mode_specs.ReverseMode):
            return None
        return next(
            (
                entry
                for entry in self.settings.proxy.reverse_proxies
                if entry.enabled and entry.listen_port == mode.listen_port()
            ),
            None,
        )

    def _reverse_request(self, flow: http.HTTPFlow) -> None:
        entry = self._reverse_entry(flow)
        if entry is None:
            return
        request = flow.request
        self._client_hosts[flow.id] = request.host_header or ""
        if not entry.preserve_host:
            scheme = "https" if entry.https else "http"
            request.host_header = url_parser.hostport(
                scheme, entry.destination_host, entry.destination_port
            )

    def _reverse_response(self, flow: http.HTTPFlow, response: http.Response) -> None:
        entry, client_host = self._reverse_entry(flow), self._client_hosts.pop(flow.id, "")
        location = response.headers.get("location")
        if entry and entry.rewrite_redirects and client_host and location:
            scheme = "https" if flow.client_conn.tls_established else "http"
            new = rewrite_redirect(location, entry.destination_url, scheme, client_host)
            response.headers["location"] = new

    def _block(self, flow: http.HTTPFlow, target: Target) -> bool:
        block, allow = self.settings.block_list, self.settings.allow_list
        if block.enabled and any_matches(block.locations, target):
            drop = block.drop_connection
        elif allow.enabled and not any_matches(allow.locations, target):
            drop = allow.drop_connection
        else:
            return False
        if drop:
            flow.kill()
        else:
            flow.response = http.Response.make(
                403, tr("Bloqueado pelo Alfândega"), {"content-type": "text/plain; charset=utf-8"}
            )
        return True

    def _serve_local_file(self, flow: http.HTTPFlow, target: Target) -> None:
        for local in self.settings.map_local.items:
            file = local_file(local, target) if local.enabled else None
            if file is None:
                continue
            try:
                content = file.read_bytes()
            except OSError as error:
                log.warning("Map Local não leu %s: %s", file, error)
                continue
            # Tipo desconhecido vai como texto, igual ao Charles.
            content_type = mimetypes.guess_type(file.name)[0] or "text/plain"
            headers = {"content-type": content_type, "x-alfandega-map-local": str(file)}
            flow.response = http.Response.make(200, content, headers)
            return

    async def _choose_address(self, request: http.Request) -> None:
        """DNS Spoofing e resolver externo: trocam o IP de destino, não o Host da requisição."""
        spoofing = self.settings.dns_spoofing
        spoofed = next(
            (
                spoof.address.strip()
                for spoof in spoofing.items
                if spoof.enabled and wildcard_matches(spoof.host.strip(), request.pretty_host)
            ),
            None,
        )
        address = spoofed if spoofing.enabled and spoofed else await self._resolve(request.host)
        if address and request.host != address:
            host_header = request.host_header
            request.host = address
            if host_header:
                request.host_header = host_header

    async def _resolve(self, host: str) -> str | None:
        """IP de `host` pelos servidores DNS configurados; None se não houver ou falhar."""
        servers = tuple(server.strip() for server in self.settings.proxy.dns_servers)
        external = self.settings.proxy.external
        if not servers or external.http.configured or external.https.configured or _is_ip(host):
            return None  # com proxy externo, quem resolve o nome é ele
        if servers not in self._resolvers:
            self._resolvers = {servers: DnsResolver(name_servers=list(servers))}
        try:
            addresses = await self._resolvers[servers].lookup_ipv4(host)
        except Exception as error:  # a biblioteca levanta tipos variados para falhas de rede
            log.warning("O DNS externo não resolveu %s: %s", host, error)
            return None
        return addresses[0] if addresses else None

    async def _client_process(self, client: connection.Client) -> str:
        if client.id not in self._processes:
            # Varre /proc: fora do loop do proxy para não segurar as outras conexões.
            self._processes[client.id] = await asyncio.to_thread(
                process_of_local_port, client.peername[1]
            )
        process = self._processes[client.id]
        return f"Processo: {process}" if process else ""

    async def _throttle_request(self, flow: http.HTTPFlow) -> None:
        """Latência (uma vez por requisição) e a chance de a requisição não chegar.

        A banda é aplicada byte a byte pelos PacedWriter das conexões.
        """
        profile = self._profile()
        size = len(http1.assemble_request_head(flow.request)) + len(flow.request.raw_content or b"")
        if not throttle.message_survives(size, profile.reliability_percent, self._chance):
            flow.kill()
            return
        await asyncio.sleep(profile.latency_ms / 1000)

    def _profile(self) -> NetworkProfile:
        return self.settings.throttle.profile()

    def _pace(self, client_id: str, direction: Literal["up", "down"]) -> throttle.Pace | None:
        """O ritmo atual de uma conexão, ou None se o Throttle não vale para ela agora."""
        config = self.settings.throttle
        target = self._targets.get(client_id)
        if not config.enabled or (config.only_selected_hosts and target is None):
            return None
        if target is not None and not config.covers(target):
            return None
        profile = config.profile()
        if direction == "down":
            kbps = profile.download_kbps * profile.utilisation_down_percent / 100
        else:
            kbps = profile.upload_kbps * profile.utilisation_up_percent / 100
        if kbps <= 0:
            return None
        return throttle.Pace(
            kbps=kbps,
            mtu=profile.mtu_bytes,
            stability_percent=profile.stability_percent,
            quality_min_percent=profile.unstable_quality_min_percent,
            quality_max_percent=profile.unstable_quality_max_percent,
        )

    def _pace_connection(
        self,
        client: connection.Client,
        conn: connection.Connection,
        direction: Literal["up", "down"],
    ) -> None:
        """Troca o escritor da conexão por um que respeita o Throttle (lido a cada pacote)."""
        master = getattr(ctx, "master", None)  # fora de um proxy rodando (testes) não existe
        proxyserver = master.addons.get("proxyserver") if master else None
        handler = proxyserver.connections.get(client.id) if proxyserver else None
        io = handler.transports.get(conn) if handler else None
        if io is None or not isinstance(io.writer, asyncio.StreamWriter):
            return  # UDP/WireGuard ou conexão que já fechou: fica sem Throttle de banda
        client_id = client.id
        io.writer = throttle.PacedWriter(  # type: ignore[assignment]
            io.writer, lambda: self._pace(client_id, direction), self._chance
        )

    def _mirror(self, request: http.Request, response: http.Response) -> None:
        try:
            target = mirror_path(Path(self.settings.mirror.directory).expanduser(), request)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(response.get_content(strict=False) or b"")
        except (OSError, ValueError) as error:
            log.warning("Mirror não salvou %s: %s", request.pretty_url, error)
