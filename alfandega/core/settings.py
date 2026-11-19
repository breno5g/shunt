"""Configurações do Alfândega: uma dataclass por ferramenta, persistidas em JSON.

Os rótulos de cada campo (schema.opt) são o que a interface mostra no formulário.
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from urllib.parse import urlsplit

from ..i18n import N_, tr
from .location import Location, Target, any_matches
from .schema import from_json, opt

log = logging.getLogger(__name__)

VERSION = 3
REWRITE_KINDS = (
    "Add Header",
    "Modify Header",
    "Remove Header",
    "Host",
    "Path",
    "URL",
    "Add Query Param",
    "Modify Query Param",
    "Remove Query Param",
    "Response Status",
    "Body",
)
# Valores que ficam salvos na configuração: marcados com N_ e traduzidos só ao mostrar.
CUSTOM_PRESET = N_("Personalizado (usa os valores abaixo)")
PROXY_AUTHENTICATIONS = (N_("nenhuma"), "basic", "ntlm")
HIGHLIGHT_COLORS = (
    N_("vermelho"),
    N_("laranja"),
    N_("amarelo"),
    N_("verde"),
    N_("azul"),
    N_("roxo"),
    N_("cinza"),
)


@dataclass(frozen=True)
class Scope:
    """Ferramenta que vale para tudo ou só para as localizações escolhidas."""

    enabled: bool = opt(False, tr("Ativar"))
    only_selected: bool = opt(False, tr("Só nas localizações abaixo"))
    locations: tuple[Location, ...] = opt((), tr("Localizações"))

    def covers(self, target: Target) -> bool:
        return self.enabled and (not self.only_selected or any_matches(self.locations, target))


@dataclass(frozen=True)
class Mirror(Scope):
    directory: str = opt("", tr("Pasta onde salvar as respostas"), "~/espelho")


@dataclass(frozen=True)
class Breakpoint:
    location: Location = opt(Location(), tr("Localização"))
    request: bool = opt(True, tr("Pausar na requisição"))
    response: bool = opt(False, tr("Pausar na resposta"))
    enabled: bool = opt(True, tr("Ativo"))

    def __str__(self) -> str:
        phases = " e ".join(
            name
            for name, on in ((tr("requisição"), self.request), (tr("resposta"), self.response))
            if on
        )
        return f"{self.location}  ({phases or tr('nenhuma fase')})"


@dataclass(frozen=True)
class Breakpoints:
    enabled: bool = opt(True, tr("Ativar breakpoints"))
    items: tuple[Breakpoint, ...] = opt((), tr("Breakpoints"))


@dataclass(frozen=True)
class RemoteMap:
    source: Location = opt(Location(), tr("De"))
    destination: Location = opt(Location(), tr("Para (campo vazio mantém o original)"))
    preserve_host: bool = opt(False, tr("Manter o cabeçalho Host original"))
    enabled: bool = opt(True, tr("Ativo"))

    def __str__(self) -> str:
        return f"{self.source}  →  {self.destination}"


@dataclass(frozen=True)
class MapRemote:
    enabled: bool = opt(True, tr("Ativar Map Remote"))
    items: tuple[RemoteMap, ...] = opt((), tr("Mapeamentos"))


@dataclass(frozen=True)
class LocalMap:
    source: Location = opt(Location(), tr("De"))
    local_path: str = opt("", tr("Arquivo ou pasta local"), "~/projeto/dist")
    case_sensitive: bool = opt(True, tr("Nome do arquivo local diferencia maiúsculas"))
    enabled: bool = opt(True, tr("Ativo"))

    def __str__(self) -> str:
        return f"{self.source}  →  {self.local_path}"


@dataclass(frozen=True)
class MapLocal:
    enabled: bool = opt(True, tr("Ativar Map Local"))
    items: tuple[LocalMap, ...] = opt((), tr("Mapeamentos"))


@dataclass(frozen=True)
class RewriteRule:
    kind: str = opt("Modify Header", tr("Tipo"), choices=REWRITE_KINDS)
    on_request: bool = opt(True, tr("Na requisição"))
    on_response: bool = opt(False, tr("Na resposta"))
    match_name: str = opt("", tr("Casar nome"), tr("vazio casa qualquer um"))
    match_name_regex: bool = opt(False, tr("Nome é regex"))
    match_value: str = opt("", tr("Casar valor"), tr("vazio casa qualquer um"))
    match_value_regex: bool = opt(False, tr("Valor é regex"))
    match_whole_value: bool = opt(False, tr("Casar o valor inteiro"))
    case_sensitive: bool = opt(False, tr("Diferenciar maiúsculas"))
    new_name: str = opt("", tr("Novo nome"))
    new_value: str = opt("", tr("Novo valor"), tr("grupos da regex: $1, $2"))
    replace_all: bool = opt(True, tr("Substituir todas as ocorrências"))
    enabled: bool = opt(True, tr("Ativa"))

    def __str__(self) -> str:
        match = ":".join(part for part in (self.match_name, self.match_value) if part)
        new = ":".join(part for part in (self.new_name, self.new_value) if part)
        return f"{self.kind}  {match or '*'}  →  {new or '(vazio)'}"


@dataclass(frozen=True)
class RewriteSet:
    name: str = opt("Novo conjunto", tr("Nome"))
    enabled: bool = opt(True, tr("Ativo"))
    locations: tuple[Location, ...] = opt((), tr("Localizações (vazio = todas)"))
    rules: tuple[RewriteRule, ...] = opt((), tr("Regras"))

    def __str__(self) -> str:
        return tr("{name}  ({count} regras)").format(name=self.name, count=len(self.rules))


@dataclass(frozen=True)
class Rewrite:
    enabled: bool = opt(True, tr("Ativar Rewrite"))
    debug: bool = opt(False, tr("Registrar cada regra aplicada no log de erros"))
    sets: tuple[RewriteSet, ...] = opt((), tr("Conjuntos"))


@dataclass(frozen=True)
class HostFilter:
    """Block List ou Allow List."""

    enabled: bool = opt(False, tr("Ativar"))
    drop_connection: bool = opt(False, tr("Derrubar a conexão em vez de responder 403"))
    locations: tuple[Location, ...] = opt((), tr("Localizações"))


@dataclass(frozen=True)
class DnsSpoof:
    host: str = opt("", "Host", tr("api.exemplo.com ou *.exemplo.com"))
    address: str = opt("", tr("Endereço IP"), "10.0.0.5")
    enabled: bool = opt(True, tr("Ativo"))

    def __str__(self) -> str:
        return f"{self.host}  →  {self.address}"


@dataclass(frozen=True)
class DnsSpoofing:
    enabled: bool = opt(True, tr("Ativar DNS Spoofing"))
    items: tuple[DnsSpoof, ...] = opt((), tr("Hosts"))


@dataclass(frozen=True)
class NetworkProfile:
    """Uma condição de rede, com os mesmos parâmetros do Throttle do Charles."""

    name: str = opt("Meu perfil", tr("Nome"))
    download_kbps: int = opt(0, tr("Download (kbps, 0 = sem limite)"))
    upload_kbps: int = opt(0, tr("Upload (kbps, 0 = sem limite)"))
    utilisation_down_percent: int = opt(100, tr("Utilização do download (%)"))
    utilisation_up_percent: int = opt(100, tr("Utilização do upload (%)"))
    latency_ms: int = opt(0, tr("Latência (ms), uma vez por requisição"))
    mtu_bytes: int = opt(1500, tr("MTU (bytes): a banda é entregue em pacotes deste tamanho"))
    reliability_percent: int = opt(
        100, tr("Confiabilidade (%): chance de uma mensagem de 10 KiB chegar inteira")
    )
    stability_percent: int = opt(100, tr("Estabilidade (%): chance de a conexão estar estável"))
    unstable_quality_min_percent: int = opt(100, tr("Qualidade mínima quando instável (%)"))
    unstable_quality_max_percent: int = opt(100, tr("Qualidade máxima quando instável (%)"))

    def __str__(self) -> str:
        return f"{self.name}  ({self.download_kbps}/{self.upload_kbps} kbps, {self.latency_ms} ms)"


def _profile(name: str, down: int, up: int, latency: int, mtu: int = 1500) -> NetworkProfile:
    return NetworkProfile(name, down, up, latency_ms=latency, mtu_bytes=mtu)


# Os nomes do Charles mais alguns de rede móvel. Os valores são típicos de cada
# tecnologia, escolhidos aqui (não os do Charles).
BUILTIN_PROFILES = (
    _profile("56 kbps Modem", 56, 48, 300, mtu=576),
    _profile("256 kbps ISDN/DSL", 256, 64, 50),
    _profile("512 kbps ISDN/DSL", 512, 128, 50),
    _profile("2 Mbps ADSL", 2000, 256, 40),
    _profile("8 Mbps ADSL2", 8000, 800, 35),
    _profile("16 Mbps ADSL2+", 16_000, 1000, 30),
    _profile("32 Mbps VDSL", 32_000, 5000, 15),
    _profile("32 Mbps Fibre", 32_000, 32_000, 5),
    _profile("100 Mbps Fibre", 100_000, 100_000, 5),
    _profile("3G lento", 500, 500, 400),
    _profile("3G", 1600, 750, 150),
    _profile("4G", 9000, 9000, 40),
    # Nomes das versões anteriores do Alfândega, para configurações salvas continuarem valendo.
    _profile("Modem 56k", 56, 33, 250, mtu=576),
    _profile("ADSL 2 Mbps", 2000, 256, 50),
    _profile("Fibra 100 Mbps", 100_000, 100_000, 5),
)


@dataclass(frozen=True)
class Throttle:
    enabled: bool = opt(False, tr("Ativar Throttle"))
    preset: str = opt(CUSTOM_PRESET, tr("Perfil de rede"), choices_from="preset_names")
    custom: NetworkProfile = opt(
        NetworkProfile(name=CUSTOM_PRESET), tr("Valores do perfil personalizado")
    )
    saved_profiles: tuple[NetworkProfile, ...] = opt(
        (), tr("Perfis salvos (aparecem na lista de perfis ao reabrir as configurações)")
    )
    only_selected_hosts: bool = opt(False, tr("Só nos hosts abaixo"))
    hosts: tuple[Location, ...] = opt((), tr("Hosts"))

    def covers(self, target: Target) -> bool:
        return self.enabled and (not self.only_selected_hosts or any_matches(self.hosts, target))

    def preset_names(self) -> tuple[str, ...]:
        names = (CUSTOM_PRESET, *(p.name for p in (*BUILTIN_PROFILES, *self.saved_profiles)))
        return tuple(dict.fromkeys(names))

    def profile(self) -> NetworkProfile:
        """O perfil em uso: um salvo, um dos prontos, ou os valores personalizados.

        Um nome que não existe mais (perfil apagado) cai no personalizado.
        """
        chosen = (*self.saved_profiles, *BUILTIN_PROFILES)
        return next((p for p in chosen if p.name == self.preset), self.custom)


@dataclass(frozen=True)
class ReverseProxy:
    listen_address: str = opt("", tr("Endereço local (vazio = o do proxy)"), "127.0.0.1")
    listen_port: int = opt(9000, tr("Porta local"))
    destination_host: str = opt("", tr("Host de destino"), "api.exemplo.com")
    destination_port: int = opt(443, tr("Porta de destino"))
    https: bool = opt(True, tr("Destino usa HTTPS"))
    preserve_host: bool = opt(False, tr("Manter o cabeçalho Host que o cliente mandou"))
    rewrite_redirects: bool = opt(
        True, tr("Reescrever redirecionamentos para o destino como redirecionamentos para cá")
    )
    enabled: bool = opt(True, tr("Ativo"))

    @property
    def destination_url(self) -> str:
        scheme = "https" if self.https else "http"
        return f"{scheme}://{self.destination_host}:{self.destination_port}"

    def __str__(self) -> str:
        return f"{self.listen_address or 'localhost'}:{self.listen_port}  →  {self.destination_url}"


@dataclass(frozen=True)
class PortForward:
    protocol: str = opt("tcp", tr("Protocolo"), choices=("tcp", "udp"))
    listen_address: str = opt("", tr("Endereço local (vazio = o do proxy)"), "127.0.0.1")
    listen_port: int = opt(15432, tr("Porta local"))
    end_port: int = opt(0, tr("Até a porta local (faixa; 0 = só uma)"))
    destination_host: str = opt("", tr("Host de destino"), "banco.interno")
    destination_port: int = opt(5432, tr("Porta de destino (a primeira, numa faixa)"))
    enabled: bool = opt(True, tr("Ativo"))

    def port_pairs(self) -> list[tuple[int, int]]:
        """(porta local, porta de destino) de cada porta da faixa, em ordem."""
        last = max(self.end_port, self.listen_port)
        return [
            (port, self.destination_port + port - self.listen_port)
            for port in range(self.listen_port, last + 1)
        ]

    def __str__(self) -> str:
        ports = f"{self.listen_port}" + (f"-{self.end_port}" if self.end_port else "")
        return (
            f"{self.protocol} {self.listen_address or 'localhost'}:{ports}  →  "
            f"{self.destination_host}:{self.destination_port}"
        )


@dataclass(frozen=True)
class ExternalProxy:
    host: str = opt("", tr("Host (vazio = não usar)"), "proxy.empresa")
    port: int = opt(3128, tr("Porta"))
    authentication: str = opt("nenhuma", tr("Autenticação"), choices=PROXY_AUTHENTICATIONS)
    username: str = opt("", tr("Usuário"))
    password: str = opt("", tr("Senha"))
    domain: str = opt("", tr("Domínio (só NTLM, opcional)"))

    @property
    def configured(self) -> bool:
        return bool(self.host.strip())


@dataclass(frozen=True)
class ExternalProxies:
    """Proxies da rede pelos quais o Alfândega sai para a internet, como no Charles."""

    http: ExternalProxy = opt(ExternalProxy(), tr("Proxy para HTTP"))
    https: ExternalProxy = opt(ExternalProxy(), tr("Proxy para HTTPS"))
    socks: ExternalProxy = opt(
        ExternalProxy(port=1080),
        tr("Proxy SOCKS5, para o tráfego que não é HTTP(S), como o encaminhamento de portas"),
    )
    bypass: tuple[str, ...] = opt(
        (), tr("Não usar proxy externo para (host ou host:porta, aceita *)"), "*.interno.com"
    )


@dataclass(frozen=True)
class Proxy:
    socks_enabled: bool = opt(False, tr("Ativar proxy SOCKS5"))
    socks_port: int = opt(8889, tr("Porta SOCKS"))
    external: ExternalProxies = opt(ExternalProxies(), tr("Proxies externos"))
    http2: bool = opt(True, "Aceitar HTTP/2")
    reverse_proxies: tuple[ReverseProxy, ...] = opt((), tr("Proxies reversos"))
    port_forwards: tuple[PortForward, ...] = opt((), tr("Encaminhamento de portas"))
    allowed_clients: tuple[str, ...] = opt(
        (), tr("Controle de acesso: IPs ou redes além de localhost"), "192.168.0.0/24"
    )
    dns_servers: tuple[str, ...] = opt(
        (), tr("Resolver DNS externo: IPs dos servidores (vazio = o do sistema)"), "1.1.1.1"
    )
    extra_modes: tuple[str, ...] = opt((), tr("Modos extras do mitmproxy"), "dns@5353")


@dataclass(frozen=True)
class CertificateEntry:
    host: str = opt("", tr("Host (aceita curinga)"), "*.exemplo.com")
    path: str = opt(
        "", tr("Arquivo: PKCS#12 (.p12/.pfx) ou PEM com chave e certificado"), "~/certs/cliente.p12"
    )
    password: str = opt("", tr("Senha do arquivo (se tiver)"))

    def __str__(self) -> str:
        return f"{self.host}  →  {self.path}"


@dataclass(frozen=True)
class Ssl:
    enabled: bool = opt(True, tr("Interceptar SSL (SSL Proxying)"))
    include: tuple[Location, ...] = opt((), tr("Interceptar só estes hosts (vazio = todos)"))
    exclude: tuple[Location, ...] = opt((), tr("Nunca interceptar estes hosts"))
    client_certificates: tuple[CertificateEntry, ...] = opt(
        (), tr("Certificados de cliente por host (vale o primeiro que casar)")
    )
    server_certificates: tuple[CertificateEntry, ...] = opt(
        (), tr("Certificados de servidor próprios por host, no lugar dos gerados pelo proxy")
    )
    ignore_server_errors: bool = opt(False, tr("Aceitar certificado inválido do servidor"))


@dataclass(frozen=True)
class Recording:
    max_body_megabytes: int = opt(0, tr("Não gravar corpos maiores que (MB, 0 = sem limite)"))
    max_flows: int = opt(0, tr("Máximo de requisições na sessão (0 = sem limite)"))
    max_websocket_messages: int = opt(
        0, tr("Máximo de mensagens WebSocket guardadas por conexão (0 = sem limite)")
    )
    include: tuple[Location, ...] = opt((), tr("Gravar só estas localizações (vazio = todas)"))
    ignore: tuple[Location, ...] = opt((), tr("Nunca gravar estas localizações"))

    def records(self, target: Target) -> bool:
        included = not self.include or any_matches(self.include, target)
        return included and not any_matches(self.ignore, target)


@dataclass(frozen=True)
class ViewerMapping:
    """Qual formato usar na Visualização para um tipo de conteúdo (Viewer Mappings)."""

    content_type: str = opt("", tr("Tipo de conteúdo"), "application/vnd.minha-api+*")
    view: str = opt("json", tr("Formato"), tr("json, xml/html, hex dump, protobuf…"))

    def __str__(self) -> str:
        return f"{self.content_type}  →  {self.view}"


@dataclass(frozen=True)
class Highlight:
    location: Location = opt(Location(), tr("Localização"))
    color: str = opt("amarelo", tr("Cor"), choices=HIGHLIGHT_COLORS)
    enabled: bool = opt(True, tr("Ativo"))

    def __str__(self) -> str:
        return f"{self.location}  ({self.color})"


@dataclass(frozen=True)
class View:
    focused: tuple[Location, ...] = opt((), tr("Hosts em foco"))
    highlights: tuple[Highlight, ...] = opt((), tr("Regras de destaque"))
    header_columns: tuple[str, ...] = opt(
        (), tr("Colunas extras na lista: valor destes cabeçalhos"), "User-Agent"
    )
    hidden_columns: tuple[str, ...] = opt(
        ("Início", "Notas"), tr("Colunas escondidas na lista"), tr("Notas")
    )
    viewer_mappings: tuple[ViewerMapping, ...] = opt(
        (), tr("Formato de visualização por tipo de conteúdo (quando estiver em auto)")
    )


@dataclass(frozen=True)
class AutoSave:
    enabled: bool = opt(False, tr("Ativar Auto Save"))
    directory: str = opt("", tr("Pasta"), "~/sessoes")
    interval_minutes: int = opt(5, tr("Intervalo (minutos)"))
    file_format: str = opt("har", tr("Formato"), choices=("har", "flows"))
    clear_after_saving: bool = opt(True, tr("Limpar a sessão depois de salvar"))


@dataclass(frozen=True)
class ProtobufMapping:
    location: Location = opt(Location(), tr("Localização"))
    message_type: str = opt("", tr("Tipo da mensagem"), "pacote.Tipo")
    delimited: bool = opt(False, tr("Lista delimitada por tamanho"))

    def __str__(self) -> str:
        return f"{self.location}  →  {self.message_type}"


@dataclass(frozen=True)
class Protobuf:
    descriptors: tuple[str, ...] = opt(
        (), tr("Arquivos de descritores (.desc, do protoc --descriptor_set_out)"), "~/api.desc"
    )
    mappings: tuple[ProtobufMapping, ...] = opt(
        (), tr("Tipo por localização (quando o Content-Type não diz messageType)")
    )


@dataclass(frozen=True)
class RemoteControl:
    """Interface web em http://control.alfandega/ (acessada através do proxy)."""

    enabled: bool = opt(False, tr("Ativar a interface web de controle"))
    username: str = opt("", tr("Usuário (vazio = acesso sem senha)"))
    password: str = opt("", tr("Senha"))


@dataclass(frozen=True)
class Advanced:
    """Regras na sintaxe do mitmproxy (o primeiro caractere é o separador)."""

    map_local: tuple[str, ...] = opt((), "map_local", "|exemplo.com/static|/home/eu/static")
    map_remote: tuple[str, ...] = opt((), "map_remote", "|https://a.com/|http://localhost:3000/")
    modify_headers: tuple[str, ...] = opt((), "modify_headers", "/~q/User-Agent/MeuAgente")
    modify_body: tuple[str, ...] = opt((), "modify_body", '/~s/"premium":false/"premium":true')


@dataclass(frozen=True)
class Settings:
    proxy: Proxy = opt(Proxy(), tr("Proxy"))
    ssl: Ssl = opt(Ssl(), "SSL")
    recording: Recording = opt(Recording(), tr("Gravação"))
    breakpoints: Breakpoints = opt(Breakpoints(), tr("Breakpoints"))
    map_remote: MapRemote = opt(MapRemote(), "Map Remote")
    map_local: MapLocal = opt(MapLocal(), "Map Local")
    rewrite: Rewrite = opt(Rewrite(), tr("Rewrite"))
    block_list: HostFilter = opt(HostFilter(), "Block List")
    allow_list: HostFilter = opt(HostFilter(), "Allow List")
    no_caching: Scope = opt(Scope(), "No Caching")
    block_cookies: Scope = opt(Scope(), "Block Cookies")
    dns_spoofing: DnsSpoofing = opt(DnsSpoofing(), "DNS Spoofing")
    mirror: Mirror = opt(Mirror(), tr("Mirror"))
    client_process: Scope = opt(Scope(), "Client Process")
    throttle: Throttle = opt(Throttle(), tr("Throttle"))
    auto_save: AutoSave = opt(AutoSave(), "Auto Save")
    view: View = opt(View(), tr("Foco, destaques e colunas"))
    protobuf: Protobuf = opt(Protobuf(), tr("Protobuf"))
    remote_control: RemoteControl = opt(RemoteControl(), tr("Controle remoto"))
    advanced: Advanced = opt(Advanced(), tr("Avançado"))


def _hosts(names: object) -> list[dict[str, str]]:
    return [{"host": name} for name in names] if isinstance(names, list) else []


def _from_v1(old: dict[str, object]) -> dict[str, object]:
    """Converte o formato plano das versões 0.1/0.2 para o atual."""
    rules = old.get("rules")
    old = {**old, **(rules if isinstance(rules, dict) else {})}
    spoofs = old.get("dns_spoofing")
    excluded = old.get("ssl_exclude")
    # "^host\.com:" era o que o botão "Não interceptar SSL deste host" gravava.
    exclude_hosts = [
        found.group(1).replace("\\.", ".")
        for pattern in (excluded if isinstance(excluded, list) else [])
        if isinstance(pattern, str) and (found := re.fullmatch(r"\^([\w\\.\-]+):", pattern))
    ]
    return {
        "advanced": {key: old.get(key, []) for key in asdict(Advanced())},
        "block_list": {
            "enabled": bool(old.get("block_list")),
            "drop_connection": old.get("block_drops_connection", False),
            "locations": _hosts(old.get("block_list")),
        },
        "allow_list": {
            "enabled": bool(old.get("allow_list")),
            "drop_connection": old.get("block_drops_connection", False),
            "locations": _hosts(old.get("allow_list")),
        },
        "no_caching": {"enabled": old.get("no_caching", False)},
        "block_cookies": {"enabled": old.get("block_cookies", False)},
        "mirror": {"enabled": bool(old.get("mirror_dir")), "directory": old.get("mirror_dir", "")},
        "dns_spoofing": {
            "items": [
                {"host": host.strip(), "address": address.strip()}
                for line in (spoofs if isinstance(spoofs, list) else [])
                if isinstance(line, str)
                for host, _, address in [line.partition("=")]
            ]
        },
        "throttle": {
            "enabled": old.get("throttle", False),
            "download_kbps": old.get("throttle_down_kbps", 0),
            "upload_kbps": old.get("throttle_up_kbps", 0),
            "latency_ms": old.get("throttle_latency_ms", 0),
        },
        "proxy": {
            "external_proxy": old.get("upstream", ""),
            "extra_modes": old.get("extra_modes", []),
        },
        "ssl": {"exclude": _hosts(exclude_hosts)},
    }


def _proxy_from_url(url: object, credentials: object) -> dict[str, object]:
    """ "http://host:porta" + "usuario:senha" das versões 0.3/0.4 → ExternalProxy."""
    parts = urlsplit(url if isinstance(url, str) else "")
    username, _, password = (credentials if isinstance(credentials, str) else "").partition(":")
    return {
        "host": parts.hostname or "",
        "port": parts.port or 3128,
        "authentication": "basic" if username else "nenhuma",
        "username": username,
        "password": password,
    }


def _from_v2(old: dict[str, object]) -> dict[str, object]:
    """Versão 2 → 3: proxy externo por protocolo e Throttle com perfis."""
    new = dict(old)
    proxy = old.get("proxy")
    if isinstance(proxy, dict):
        external = _proxy_from_url(proxy.get("external_proxy"), proxy.get("external_proxy_auth"))
        preserve = proxy.get("preserve_host_in_reverse") is True
        reverses = proxy.get("reverse_proxies")
        new["proxy"] = {
            **proxy,
            # O "manter Host" era um só para todos os proxies reversos; agora é por entrada.
            "reverse_proxies": [
                {**entry, "preserve_host": preserve} if isinstance(entry, dict) else entry
                for entry in (reverses if isinstance(reverses, list) else [])
            ],
            "external": {
                "http": external,
                "https": external,
                "bypass": proxy.get("external_proxy_bypass", []),
            },
        }
    ssl = old.get("ssl")
    if isinstance(ssl, dict):
        single = ssl.get("client_certificates")
        entries = [{"host": "*", "path": single}] if isinstance(single, str) and single else []
        new["ssl"] = {**ssl, "client_certificates": entries}
    throttle = old.get("throttle")
    if isinstance(throttle, dict):
        values = {key: value for key, value in throttle.items() if key in _PROFILE_FIELDS}
        new["throttle"] = {**throttle, "custom": {**values, "name": CUSTOM_PRESET}}
    return new


_PROFILE_FIELDS = frozenset(field.name for field in fields(NetworkProfile)) - {"name"}


def load(path: Path) -> Settings:
    try:
        raw = json.loads(path.read_text())
    except FileNotFoundError:
        return Settings()
    except (OSError, ValueError):
        log.exception("Configuração ilegível em %s; usando o padrão", path)
        return Settings()
    if not isinstance(raw, dict):
        log.error("Configuração em %s não é um objeto JSON; usando o padrão", path)
        return Settings()
    version = raw.get("version")
    if version not in (2, VERSION):
        raw = _from_v1(raw)
    if version != VERSION:
        raw = _from_v2(raw)
    return from_json(Settings, raw)


def save(path: Path, settings: Settings) -> None:
    """Grava atomicamente e só para o dono: a configuração guarda senhas (proxy, certificados)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    document = {"version": VERSION, **asdict(settings)}
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            file.write(json.dumps(document, indent=2, ensure_ascii=False))
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    path.chmod(0o600)  # um arquivo antigo, criado antes com outra permissão
