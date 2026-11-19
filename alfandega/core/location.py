"""Localização no estilo do Charles: protocolo, host, porta, caminho e query.

Campo vazio casa com qualquer valor; `*` casa qualquer trecho e `?` um caractere.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import urlsplit

from ..i18n import tr
from .schema import opt

DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(frozen=True)
class Target:
    """As partes de uma URL contra as quais uma Location é comparada."""

    scheme: str
    host: str
    port: int
    path: str
    query: str = ""


@lru_cache(maxsize=2048)
def _wildcard(pattern: str) -> re.Pattern[str]:
    parts = (".*" if char == "*" else "." if char == "?" else re.escape(char) for char in pattern)
    return re.compile("".join(parts), re.IGNORECASE)


def wildcard_matches(pattern: str, value: str) -> bool:
    """`value` inteiro casa com o curinga, sem diferenciar maiúsculas (vazio casa tudo)."""
    return not pattern or _wildcard(pattern).fullmatch(value) is not None


def wildcard_found(pattern: str, value: str) -> bool:
    """O curinga aparece em qualquer ponto de `value` (vazio casa tudo)."""
    return not pattern or _wildcard(pattern).search(value) is not None


def wildcard_source(pattern: str) -> str:
    """Código-fonte da regex equivalente ao curinga (vazio casa tudo)."""
    return _wildcard(pattern).pattern if pattern else ".*"


def rooted(path: str) -> str:
    """O padrão de caminho com a barra inicial que o usuário pode ter omitido."""
    return path if not path or path.startswith(("/", "*")) else f"/{path}"


def tail_after_folder(pattern: str, path: str) -> str | None:
    """O que vem em `path` depois da "pasta" de um padrão cujo último trecho tem curinga.

    É o pedaço que Map Remote e Map Local reaproveitam: para `/api/*` e `/api/users/7`
    devolve "users/7"; para `/*.php` e `/sub/page.php`, "sub/page.php". Padrão vazio vale
    como `/*`. Devolve None se o último trecho do padrão não tem curinga.
    """
    pattern = rooted(pattern) or "/*"
    last_segment = pattern.rsplit("/", 1)[-1]
    if "*" not in last_segment and "?" not in last_segment:
        return None
    return path.split("/", pattern.count("/"))[-1]


@dataclass(frozen=True)
class Location:
    """Como no Charles: host e caminho não diferenciam maiúsculas, um caminho sem
    curinga casa só ele mesmo, e a query casa se o padrão aparecer em qualquer ponto dela."""

    protocol: str = opt("", tr("Protocolo"), choices=("", "http", "https"))
    host: str = opt("", "Host", tr("api.exemplo.com ou *.exemplo.com"))
    port: str = opt("", tr("Porta"), "443")
    path: str = opt("", tr("Caminho"), tr("/api/* (sem * casa só o caminho exato)"))
    query: str = opt("", tr("Query"), tr("id=1 (casa em qualquer ponto da query)"))
    enabled: bool = opt(True, tr("Ativa"))

    def matches(self, target: Target) -> bool:
        return (
            wildcard_matches(self.protocol, target.scheme)
            and wildcard_matches(self.host, target.host)
            and wildcard_matches(self.port, str(target.port))
            and wildcard_matches(rooted(self.path), target.path)
            and wildcard_found(self.query, target.query)
        )

    def __str__(self) -> str:
        port = f":{self.port}" if self.port else ""
        query = f"?{self.query}" if self.query else ""
        return f"{self.protocol or '*'}://{self.host or '*'}{port}{rooted(self.path)}{query}"


def any_matches(locations: tuple[Location, ...], target: Target) -> bool:
    """Alguma localização ativa da lista casa com `target`."""
    return any(location.enabled and location.matches(target) for location in locations)


def location_of_url(url: str) -> Location:
    """Location que casa exatamente com `url` (útil para "adicionar a partir deste flow")."""
    parts = urlsplit(url)
    return Location(
        protocol=parts.scheme if parts.scheme in DEFAULT_PORTS else "",
        host=parts.hostname or "",
        port=str(parts.port) if parts.port else "",
        path=parts.path,
        query=parts.query,
    )
