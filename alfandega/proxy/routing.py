"""Proxies externos, como no Charles: um para HTTP, um para HTTPS e um SOCKS para o resto.

O mitmproxy fala com um proxy de saída só como cliente HTTP (CONNECT para túneis, URL
absoluta para HTTP simples) e só com autenticação Basic. O que ele não sabe fazer — NTLM,
SOCKS5 e sair direto para um host da lista de exceções no meio do modo "upstream" — passa
pelo relay local (upstream_relay.py), que o mitmproxy enxerga como um proxy HTTP comum.
"""

from __future__ import annotations

import base64
import logging
from dataclasses import dataclass
from typing import Protocol

from mitmproxy import http
from mitmproxy.proxy import mode_specs, server_hooks

from ..core.location import wildcard_matches
from ..core.settings import ExternalProxies, ExternalProxy, PortForward
from ..i18n import tr
from .upstream_relay import Route

log = logging.getLogger(__name__)

Address = tuple[str, int]
LOCALHOST = "127.0.0.1"


class RelayPorts(Protocol):
    """O que o roteamento usa do relay (permite trocar por um falso nos testes)."""

    def proxy_listener(self, route: Route) -> int: ...
    def fixed_listener(self, route: Route, host: str, port: int) -> int: ...


@dataclass(frozen=True)
class Hop:
    """Para onde o mitmproxy manda o tráfego de um protocolo, e com que credencial."""

    address: Address
    authorization: str = ""
    """Valor do Proxy-Authorization (Basic) que o mitmproxy deve mandar; vazio = nenhum."""


def basic_authorization(proxy: ExternalProxy) -> str:
    credentials = f"{proxy.username}:{proxy.password}".encode()
    return "Basic " + base64.b64encode(credentials).decode()


def route_of(proxy: ExternalProxy, kind: str) -> Route:
    authentication = proxy.authentication if proxy.authentication in ("basic", "ntlm") else "none"
    return Route(
        kind=kind,  # type: ignore[arg-type]
        host=proxy.host.strip(),
        port=proxy.port,
        authentication=authentication,  # type: ignore[arg-type]
        username=proxy.username,
        password=proxy.password,
        domain=proxy.domain,
    )


def validate(external: ExternalProxies) -> None:
    """Levanta ValueError se a configuração não puder ser usada."""
    for name, proxy in (("HTTP", external.http), ("HTTPS", external.https)):
        if proxy.configured and not 0 < proxy.port < 65536:
            raise ValueError(
                tr("Proxy externo {name} com porta inválida: {port}").format(
                    name=name, port=proxy.port
                )
            )
    socks = external.socks
    if socks.configured and socks.authentication == "ntlm":
        raise ValueError(tr("O proxy SOCKS aceita só autenticação Basic (usuário e senha)."))
    if socks.configured and not 0 < socks.port < 65536:
        raise ValueError(tr("Proxy SOCKS com porta inválida: {port}").format(port=socks.port))


def is_bypassed(bypass: tuple[str, ...], host: str, port: int) -> bool:
    """O host (ou host:porta) está na lista de exceções; aceita curingas, como no Charles."""
    for pattern in (item.strip() for item in bypass):
        if not pattern:
            continue
        name, separator, pattern_port = pattern.rpartition(":")
        if separator and pattern_port.isdigit() and "]" not in pattern_port:
            if int(pattern_port) == port and wildcard_matches(name, host):
                return True
        elif wildcard_matches(pattern, host):
            return True
    return False


class Routing:
    """Decide, flow a flow, por onde o mitmproxy sai (usado pelos hooks de tools.py)."""

    def __init__(self) -> None:
        self.external = ExternalProxies()
        self.http_hop: Hop | None = None
        self.https_hop: Hop | None = None
        self.direct_hop: Hop | None = None
        self._relay: RelayPorts | None = None

    def apply(self, external: ExternalProxies, relay: RelayPorts) -> None:
        """Prepara os destinos (abrindo portas no relay se preciso). ValueError se inválida."""
        validate(external)
        self.external, self._relay = external, relay
        self.http_hop = self._hop(external.http, relay)
        self.https_hop = self._hop(external.https, relay)
        uses_upstream = self.http_hop is not None or self.https_hop is not None
        # No modo upstream do mitmproxy todo túnel precisa de um proxy: o "direto" é o relay.
        direct = Route(kind="direct")
        self.direct_hop = Hop((LOCALHOST, relay.proxy_listener(direct))) if uses_upstream else None

    @staticmethod
    def _hop(proxy: ExternalProxy, relay: RelayPorts) -> Hop | None:
        if not proxy.configured:
            return None
        if proxy.authentication == "ntlm":
            return Hop((LOCALHOST, relay.proxy_listener(route_of(proxy, "http"))))
        authorization = basic_authorization(proxy) if proxy.authentication == "basic" else ""
        return Hop((proxy.host.strip(), proxy.port), authorization)

    def mode(self) -> str:
        """O modo principal do mitmproxy: "regular" ou "upstream:"; a rota é decidida por flow."""
        hop = self.https_hop or self.http_hop
        return f"upstream:http://{hop.address[0]}:{hop.address[1]}" if hop else "regular"

    def forward_destination(self, forward: PortForward, port: int) -> tuple[str, int]:
        """Destino de uma porta encaminhada: pelo SOCKS externo quando há um (só TCP)."""
        socks = self.external.socks
        bypassed = is_bypassed(self.external.bypass, forward.destination_host, port)
        if not socks.configured or forward.protocol != "tcp" or bypassed or self._relay is None:
            return forward.destination_host, port
        route = route_of(socks, "socks5")
        return LOCALHOST, self._relay.fixed_listener(route, forward.destination_host, port)

    # --- hooks ---------------------------------------------------------------------

    def tunnel(self, flow: http.HTTPFlow) -> None:
        """CONNECT do cliente: pelo proxy HTTPS, ou direto (relay) se não houver ou for exceção."""
        if self.direct_hop is None:
            return  # modo regular: o mitmproxy já conecta direto
        request = flow.request
        bypassed = is_bypassed(self.external.bypass, request.pretty_host, request.port)
        hop = self.direct_hop if bypassed or self.https_hop is None else self.https_hop
        flow.server_conn.via = ("http", hop.address)

    def tunnel_to_upstream(self, flow: http.HTTPFlow) -> None:
        """O CONNECT que o mitmproxy manda ao proxy de saída leva a credencial Basic dele.

        Neste gancho o flow é o do próprio CONNECT: o servidor dele é o proxy de saída.
        """
        hop = self._hop_with_address(flow.server_conn.address)
        if hop and hop.authorization:
            flow.request.headers["Proxy-Authorization"] = hop.authorization

    def plain_request(self, flow: http.HTTPFlow) -> None:
        """Requisição HTTP simples (fora de túnel): pelo proxy HTTP ou direto."""
        request = flow.request
        if self.direct_hop is None or request.scheme != "http" or request.method == "CONNECT":
            return
        if flow.server_conn.via is not None and self._hop_at(flow.server_conn.via) is None:
            return  # outra rota já foi escolhida (ex.: reenvio de um flow antigo)
        bypassed = is_bypassed(self.external.bypass, request.pretty_host, request.port)
        hop = None if bypassed else self.http_hop
        if hop is None:
            flow.server_conn.via = None
            # Para um proxy o mitmproxy manda a URL inteira; para o servidor, só o caminho.
            request.authority = ""
            request.headers.pop("Proxy-Authorization", None)
            return
        flow.server_conn.via = ("http", hop.address)
        if hop.authorization:
            request.headers["Proxy-Authorization"] = hop.authorization

    def socks_client_connection(self, data: server_hooks.ServerConnectionHookData) -> None:
        """Conexão de um cliente do nosso servidor SOCKS: sai pelo SOCKS externo, se houver.

        É o "SOCKS para o tráfego que não é HTTP(S)" do Charles. Na hora de conectar o
        mitmproxy ainda não sabe o protocolo, então vale para tudo que entrou pelo SOCKS e
        não vai para um proxy HTTP externo (que já é o caminho do HTTP simples).
        """
        server, socks = data.server, self.external.socks
        if self._relay is None or not socks.configured or server.via is not None:
            return
        if not isinstance(data.client.proxy_mode, mode_specs.Socks5Mode) or not server.address:
            return
        host, port = server.address
        if self._hop_with_address(server.address) or is_bypassed(self.external.bypass, host, port):
            return
        if server.transport_protocol != "tcp":
            return  # o relay só leva TCP
        if not server.sni:
            server.sni = host  # o TLS com o servidor continua pedindo o nome certo
        listener = self._relay.fixed_listener(route_of(socks, "socks5"), host, port)
        server.address = (LOCALHOST, listener)

    def _hop_at(self, via: object) -> Hop | None:
        if not isinstance(via, tuple) or len(via) != 2:
            return None
        return self._hop_with_address(via[1])

    def _hop_with_address(self, address: object) -> Hop | None:
        hops = (self.http_hop, self.https_hop, self.direct_hop)
        wanted = tuple(address) if isinstance(address, tuple | list) else None
        return next((hop for hop in hops if hop and hop.address == wanted), None)
