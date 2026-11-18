"""Traduz `Settings` do Alfândega para a configuração XML (XStream) do Charles 4.6.

Só as ferramentas comparadas são traduzidas; todas as outras ficam desligadas. O arquivo
base (cópia do ~/.charles.config do usuário) entra só como texto: nada dele é impresso.
"""

from __future__ import annotations

from xml.etree import ElementTree as ET

from alfandega.core.location import Location
from alfandega.core.settings import HostFilter, RewriteRule, Scope, Settings

RULE_TYPES = {
    "Add Header": 1,
    "Remove Header": 2,
    "Modify Header": 3,
    "Host": 4,
    "Path": 5,
    "URL": 6,
    "Body": 7,
    "Add Query Param": 8,
    "Modify Query Param": 9,
    "Remove Query Param": 10,
    "Response Status": 11,
}
REPLACE_FIRST, REPLACE_ALL = 1, 2
DROP_CONNECTION, RETURN_403 = 0, 1


def _node(tag: str, *children: ET.Element, text: str | bool | int | None = None) -> ET.Element:
    node = ET.Element(tag)
    if text is not None:
        node.text = str(text).lower() if isinstance(text, bool) else str(text)
    node.extend(children)
    return node


def _optional(tag: str, value: str) -> list[ET.Element]:
    # Em branco, estes campos ficam ausentes (null) na configuração do Charles.
    return [_node(tag, text=value)] if value else []


def _location(tag: str, location: Location) -> ET.Element:
    return _node(
        tag,
        *_optional("protocol", location.protocol),
        *_optional("host", location.host),
        *_optional("port", location.port),
        *_optional("path", location.path),
        *_optional("query", location.query),
    )


def _patterns(tag: str, locations: tuple[Location, ...]) -> ET.Element:
    matches = [
        _node("locationMatch", _location("location", location), _node("enabled", text=True))
        for location in locations
    ]
    return _node(tag, _node("locationPatterns", *matches))


def _rule(rule: RewriteRule) -> ET.Element:
    # Como nas regras exportadas pela interface do Charles: nome em branco fica ausente
    # (null) e valor em branco vira elemento vazio (""). A diferença importa: com newValue
    # null, uma regra de Body escreve o texto "null" no corpo.
    return _node(
        "rewriteRule",
        _node("active", text=rule.enabled),
        _node("ruleType", text=RULE_TYPES[rule.kind]),
        *_optional("matchHeader", rule.match_name),
        _node("matchValue", text=rule.match_value),
        _node("matchHeaderRegex", text=rule.match_name_regex),
        _node("matchValueRegex", text=rule.match_value_regex),
        _node("matchRequest", text=rule.on_request),
        _node("matchResponse", text=rule.on_response),
        *_optional("newHeader", rule.new_name),
        _node("newValue", text=rule.new_value),
        _node("newHeaderRegex", text=False),
        _node("newValueRegex", text=False),
        _node("matchWholeValue", text=rule.match_whole_value),
        _node("caseSensitive", text=rule.case_sensitive),
        _node("replaceType", text=REPLACE_ALL if rule.replace_all else REPLACE_FIRST),
    )


def _rewrite(settings: Settings) -> ET.Element:
    sets = [
        _node(
            "rewriteSet",
            _node("active", text=rule_set.enabled),
            _node("name", text=rule_set.name),
            _patterns("hosts", rule_set.locations),
            _node("rules", *(_rule(rule) for rule in rule_set.rules)),
        )
        for rule_set in settings.rewrite.sets
    ]
    return _node(
        "rewrite",
        _node("toolEnabled", text=settings.rewrite.enabled and bool(sets)),
        _node("debugging", text=False),
        _node("sets", *sets),
    )


def _map_remote(settings: Settings) -> ET.Element:
    mappings = [
        _node(
            "mapMapping",
            _location("sourceLocation", item.source),
            _location("destLocation", item.destination),
            _node("preserveHostHeader", text=item.preserve_host),
            _node("enabled", text=item.enabled),
        )
        for item in settings.map_remote.items
    ]
    return _node(
        "map",
        _node("toolEnabled", text=settings.map_remote.enabled and bool(mappings)),
        _node("mappings", *mappings),
    )


def _map_local(settings: Settings) -> ET.Element:
    mappings = [
        _node(
            "mapLocalMapping",
            _location("sourceLocation", item.source),
            _node("dest", text=item.local_path),
            _node("enabled", text=item.enabled),
            _node("caseSensitive", text=item.case_sensitive),
        )
        for item in settings.map_local.items
    ]
    return _node(
        "mapLocal",
        _node("toolEnabled", text=settings.map_local.enabled and bool(mappings)),
        _node("mappings", *mappings),
    )


def _host_filter(tag: str, config: HostFilter) -> ET.Element:
    return _node(
        tag,
        _patterns("locations", config.locations),
        _node("toolEnabled", text=config.enabled),
        _node("useSelectedLocations", text=False),
        _node("action", text=DROP_CONNECTION if config.drop_connection else RETURN_403),
    )


def _scope(scope: Scope) -> ET.Element:
    return _node(
        "selectedHostsTool",
        _patterns("locations", scope.locations),
        _node("toolEnabled", text=scope.enabled),
        _node("useSelectedLocations", text=scope.only_selected),
    )


def _dns_spoofing(settings: Settings) -> ET.Element:
    spoofs = [
        _node(
            "dnsSpoof",
            _node("name", text=item.host),
            _node("address", text=item.address),
            _node("enabled", text=item.enabled),
        )
        for item in settings.dns_spoofing.items
    ]
    return _node(
        "dnsSpoofing",
        _node("toolEnabled", text=settings.dns_spoofing.enabled and bool(spoofs)),
        _node("spoofs", *spoofs),
    )


def tool_entries(settings: Settings) -> dict[str, ET.Element]:
    """Configuração de cada ferramenta comparada, pela chave que o Charles usa."""
    return {
        "Rewrite": _rewrite(settings),
        "Map Remote": _map_remote(settings),
        "Map Local": _map_local(settings),
        "Block List": _host_filter("blacklist", settings.block_list),
        "Allow List": _host_filter("whitelist", settings.allow_list),
        "No Caching": _scope(settings.no_caching),
        "Block Cookies": _scope(settings.block_cookies),
        "DNS Spoofing": _dns_spoofing(settings),
    }


UNLIMITED_KBPS = 10_000_000


def _throttling(root: ET.Element, settings: Settings) -> None:
    """O perfil de rede do Alfândega nos campos do Throttle do Charles (sem lista de hosts)."""
    profile = settings.throttle.profile()
    for tag, value in (
        # No Alfândega 0 é "sem limite"; no Charles seria banda zero (nada passa).
        ("bandwidthDown", float(profile.download_kbps or UNLIMITED_KBPS)),
        ("bandwidthUp", float(profile.upload_kbps or UNLIMITED_KBPS)),
        ("utilisationDown", profile.utilisation_down_percent),
        ("utilisationUp", profile.utilisation_up_percent),
        ("latency", profile.latency_ms),
        ("reliability", profile.reliability_percent),
        ("mtu", profile.mtu_bytes),
        ("lowQuality", profile.unstable_quality_min_percent),
        ("highQuality", profile.unstable_quality_max_percent),
        ("stability", profile.stability_percent),
    ):
        _set(root, f"throttlingConfiguration/{tag}", str(value))
    _set(root, "throttlingConfiguration/selectedHosts", "false")


def _set(root: ET.Element, path: str, value: str) -> None:
    node = root.find(path)
    if node is not None:
        node.text = value


def scenario_config(base: str, port: int, settings: Settings) -> str:
    """Cópia de `base` ouvindo em `port`, com as ferramentas de `settings` e o resto desligado."""
    start = base.index("<configuration")
    # O cabeçalho traz "<?charles serialisation-version ?>": sem ele o Charles ignora o
    # arquivo inteiro e sobe com a configuração padrão (porta 8888, sem registro).
    header, root = base[:start], ET.fromstring(base[start:])
    _set(root, "proxyConfiguration/port", str(port))
    for flag in ("enableSOCKSProxy", "dynamicHTTPPort", "dynamicSOCKSPort"):
        _set(root, f"proxyConfiguration/{flag}", "false")
    _set(root, "externalProxyConfiguration/enabled", "false")
    _set(root, "externalDNSResolverConfiguration/enabled", "false")
    _set(root, "remoteControlConfiguration/enabled", "false")
    _set(root, "startupConfiguration/checkUpdates", "false")
    _set(root, "startupConfiguration/throttling", str(settings.throttle.enabled).lower())
    _throttling(root, settings)
    configs = root.find("toolConfiguration/configs")
    if configs is None:
        raise ValueError("a configuração base do Charles não tem toolConfiguration/configs")
    entries = tool_entries(settings)
    for entry in list(configs):
        if entry.findtext("string") in entries:
            configs.remove(entry)
            continue
        # Breakpoints, Mirror, Auto Save etc. do usuário: desligados para não interferir.
        for flag in ("toolEnabled", "active"):
            for node in entry.iter(flag):
                node.text = "false"
    for name, config in entries.items():
        configs.append(_node("entry", _node("string", text=name), config))
    return header + ET.tostring(root, encoding="unicode")
