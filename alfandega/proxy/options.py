"""Tradução das configurações para as opções do mitmproxy."""

from __future__ import annotations

from ..core.location import Location, wildcard_source
from ..core.settings import Settings
from ..i18n import tr
from .routing import Routing


def _host_port(location: Location) -> str:
    return f"{wildcard_source(location.host)}:{wildcard_source(location.port)}"


def _ssl_host_filters(settings: Settings) -> tuple[list[str], list[str]]:
    """(ignore_hosts, allow_hosts): regex sobre "host:porta". O mitmproxy só aceita um dos dois."""
    ssl = settings.ssl
    include = [_host_port(location) for location in ssl.include if location.enabled]
    exclude = [_host_port(location) for location in ssl.exclude if location.enabled]
    if not ssl.enabled:
        return ["."], []
    if not include:
        return [f"^(?:{pattern})$" for pattern in exclude], []
    if not exclude:
        return [], [f"^(?:{pattern})$" for pattern in include]
    return [], [f"^(?!(?:{'|'.join(exclude)})$)(?:{'|'.join(include)})$"]


def proxy_modes(settings: Settings, routing: Routing | None = None) -> list[str]:
    """Os modos do mitmproxy. `routing` (já aplicado) decide o modo principal e por onde
    saem as portas encaminhadas; sem ele, tudo sai direto."""
    proxy = settings.proxy
    modes = [routing.mode() if routing else "regular"]
    if proxy.socks_enabled:
        modes.append(f"socks5@{proxy.socks_port}")
    for reverse in proxy.reverse_proxies:
        if reverse.enabled:
            listen = _listen(reverse.listen_address, reverse.listen_port)
            modes.append(f"reverse:{reverse.destination_url}@{listen}")
    for forward in proxy.port_forwards:
        if not forward.enabled:
            continue
        pairs = forward.port_pairs()
        if len(pairs) > MAX_FORWARDED_PORTS:
            raise ValueError(
                tr(
                    "Faixa grande demais no encaminhamento de portas ({len} portas; o "
                    "máximo é {MAX_FORWARDED_PORTS})."
                ).format(len=len(pairs), MAX_FORWARDED_PORTS=MAX_FORWARDED_PORTS)
            )
        for local, remote in pairs:
            host, port = (
                routing.forward_destination(forward, remote)
                if routing
                else (forward.destination_host, remote)
            )
            modes.append(
                f"reverse:{forward.protocol}://{host}:{port}"
                f"@{_listen(forward.listen_address, local)}"
            )
    return [*modes, *proxy.extra_modes]


MAX_FORWARDED_PORTS = 256


def _listen(address: str, port: int) -> str:
    """O "@endereço:porta" de um modo do mitmproxy (IPv6 entre colchetes)."""
    address = address.strip()
    if not address:
        return str(port)
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def mitmproxy_options(
    settings: Settings,
    server_certificates: list[str] | None = None,
    routing: Routing | None = None,
) -> dict[str, object]:
    """`server_certificates` e `routing` vêm já preparados por tools.Tools.apply."""
    ignore_hosts, allow_hosts = _ssl_host_filters(settings)
    body_limit = settings.recording.max_body_megabytes
    return {
        "mode": proxy_modes(settings, routing),
        "ignore_hosts": ignore_hosts,
        "allow_hosts": allow_hosts,
        "http2": settings.proxy.http2,
        # O Host de cada proxy reverso é decidido por entrada, em tools.py.
        "keep_host_header": True,
        "ssl_insecure": settings.ssl.ignore_server_errors,
        # Certificado de cliente por host fica com certificates.ClientCertificates: o
        # client_certs do mitmproxy brigaria com ele por chave de outro tipo.
        "client_certs": None,
        "certs": list(server_certificates or []),
        # Acima do limite o corpo passa direto para o cliente, sem ser guardado.
        "stream_large_bodies": f"{body_limit}m" if body_limit > 0 else None,
        "map_local": list(settings.advanced.map_local),
        "map_remote": list(settings.advanced.map_remote),
        "modify_headers": list(settings.advanced.modify_headers),
        "modify_body": list(settings.advanced.modify_body),
    }
