"""Ferramenta Rewrite: aplica conjuntos de regras a requisições e respostas.

O comportamento segue o do Charles 4.6.8, conferido caso a caso em tests/differential.
"""

from __future__ import annotations

import codecs
import logging
import re
from typing import Literal
from urllib.parse import quote, unquote_plus

from mitmproxy import http

from ..core.location import Target, any_matches
from ..core.settings import Rewrite, RewriteRule, RewriteSet
from ..i18n import tr

log = logging.getLogger(__name__)

Phase = Literal["request", "response"]
Pair = tuple[str, str]

_HEADER_KINDS = ("Add Header", "Modify Header", "Remove Header")
_QUERY_KINDS = ("Add Query Param", "Modify Query Param", "Remove Query Param")
# Regras sobre a URL valem sempre na requisição, marcadas ou não as caixas
# "na requisição"/"na resposta" (é assim no Charles).
_URL_KINDS = ("Host", "Path", "URL", *_QUERY_KINDS)
_TEXT_TYPE_HINTS = ("json", "xml", "javascript", "ecmascript", "urlencoded", "html", "yaml", "csv")
_CHARSET = re.compile(r"charset=[\"']?([\w.:-]+)", re.IGNORECASE)


def target_of(request: http.Request) -> Target:
    """A URL da requisição como está agora (ferramentas anteriores podem tê-la mudado)."""
    path, _, query = request.path.partition("?")
    return Target(request.scheme, request.pretty_host, request.port, path, query)


def _flags(rule: RewriteRule) -> int:
    return 0 if rule.case_sensitive else re.IGNORECASE


def validate(rule: RewriteRule) -> None:
    """Levanta ValueError se alguma regex da regra não compila."""
    for pattern, is_regex in (
        (rule.match_name, rule.match_name_regex),
        (rule.match_value, rule.match_value_regex),
    ):
        if is_regex:
            try:
                re.compile(pattern)
            except re.error as error:
                raise ValueError(
                    tr("Regex inválida em Rewrite ({pattern!r}): {error}").format(
                        pattern=pattern, error=error
                    )
                ) from error


def replace_value(value: str, rule: RewriteRule) -> str | None:
    """Valor depois da troca de match_value por new_value; None se não casa."""
    if not rule.match_value:
        return rule.new_value  # vazio casa qualquer coisa: troca o valor inteiro
    if rule.match_value_regex:
        source = rule.match_value
        # Grupos no estilo Perl ($1) viram a sintaxe do Python (\g<1>).
        template = re.sub(r"\$(\d+)", r"\\g<\1>", rule.new_value.replace("\\", "\\\\"))
    else:
        source = re.escape(rule.match_value)
        template = rule.new_value.replace("\\", "\\\\")
    pattern = re.compile(source, _flags(rule))
    if rule.match_whole_value:
        found = pattern.fullmatch(value)
        return found.expand(template) if found else None
    if not pattern.search(value):
        return None
    return pattern.sub(template, value, count=0 if rule.replace_all else 1)


def _name_matches(name: str, rule: RewriteRule) -> bool:
    if not rule.match_name:
        return True
    source = rule.match_name if rule.match_name_regex else re.escape(rule.match_name)
    return re.fullmatch(source, name, _flags(rule)) is not None


def rewrite_indexed(pairs: list[Pair], rule: RewriteRule) -> list[tuple[Pair, int | None]]:
    """Aplica uma regra de cabeçalho ou de parâmetro de query a uma lista de pares.

    Cada par do resultado vem com o índice do par original que ficou intacto, ou None
    se foi acrescentado ou alterado (quem regrava a query usa isso para não mexer no resto).
    """
    action = rule.kind.split()[0]  # Add, Modify ou Remove

    def selected(pair: Pair) -> bool:
        name, value = pair
        value_matches = not rule.match_value or replace_value(value, rule) is not None
        return _name_matches(name, rule) and value_matches

    def new_value(value: str) -> str:
        # Sem valor novo, o Charles mantém o valor que encontrou.
        replaced = replace_value(value, rule) if rule.new_value else value
        return value if replaced is None else replaced

    intact = [(pair, index) for index, pair in enumerate(pairs)]
    if action == "Remove":
        return [(pair, index) for pair, index in intact if not selected(pair)]
    if action == "Add":
        if rule.new_value and not (rule.match_name or rule.match_value):
            return [*intact, ((rule.new_name, rule.new_value), None)]
        # Com condição, entra um par para cada item que casa, com o valor dele já trocado.
        added = [
            (rule.new_name, new_value(value)) for name, value in pairs if selected((name, value))
        ]
        return [*intact, *((pair, None) for pair in added)]

    def modified(pair: Pair, index: int) -> tuple[Pair, int | None]:
        if not selected(pair):
            return pair, index
        changed = (rule.new_name or pair[0], new_value(pair[1]))
        return changed, index if changed == pair else None

    return [modified(pair, index) for pair, index in intact]


def rewrite_pairs(pairs: list[Pair], rule: RewriteRule) -> list[Pair]:
    return [pair for pair, _ in rewrite_indexed(pairs, rule)]


def _rewrite_headers(message: http.Message, rule: RewriteRule) -> None:
    pairs = rewrite_pairs(list(message.headers.items(multi=True)), rule)
    message.headers = http.Headers(
        [
            (name.encode("utf-8", "surrogateescape"), value.encode("utf-8", "surrogateescape"))
            for name, value in pairs
        ]
    )


def _rewrite_query(request: http.Request, rule: RewriteRule) -> None:
    path, _, query = request.path.partition("?")
    raw = [parameter.partition("=") for parameter in query.split("&")] if query else []
    decoded = [(unquote_plus(name), unquote_plus(value)) for name, _, value in raw]
    result = rewrite_indexed(decoded, rule)
    if [origin for _, origin in result] == list(range(len(raw))):
        return  # nada mudou: a query fica como veio, byte a byte
    # Mudou algo: como o Charles, a query inteira é recodificada (espaço vira %20), e só
    # um parâmetro que veio sem "=" continua sem ele.
    parts = [
        quote(name, safe="")
        + ("" if origin is not None and not raw[origin][1] else f"={quote(value, safe='')}")
        for (name, value), origin in result
    ]
    request.path = f"{path}?{'&'.join(parts)}" if parts else path


def _rewrite_url_part(request: http.Request, rule: RewriteRule) -> None:
    if rule.match_value and not rule.new_value:
        return  # sem valor novo, o Charles não mexe em host, caminho ou URL
    if rule.kind == "Host":
        replaced = replace_value(request.pretty_host, rule)
        if replaced:
            host, _, port = replaced.partition(":")
            request.host = host
            if port.isdigit():
                request.port = int(port)
        return
    path, separator, query = request.path.partition("?")
    if rule.kind == "Path":
        replaced = replace_value(path, rule)
        if replaced is not None:
            request.path = f"{replaced}{separator}{query}"
        return
    # URL: a regra olha a URL sem a query, que é mantida se a troca não trouxer outra.
    replaced = replace_value(request.url.partition("?")[0], rule)
    if replaced:
        request.url = replaced if "?" in replaced or not query else f"{replaced}?{query}"


def _rewrite_status(response: http.Response, rule: RewriteRule) -> None:
    replaced = replace_value(f"{response.status_code} {response.reason}".strip(), rule)
    if replaced is None:
        return
    code, _, reason = replaced.strip().partition(" ")
    if not code.isdigit():
        log.warning("Rewrite de status ignorado: %r não começa com um número", replaced)
        return
    response.status_code = int(code)
    response.reason = reason


def _is_text(message: http.Message) -> bool:
    content_type = message.headers.get("content-type", "").partition(";")[0].strip().lower()
    return (
        not content_type
        or content_type.startswith("text/")
        or any(hint in content_type for hint in _TEXT_TYPE_HINTS)
    )


def _charset(message: http.Message) -> str:
    content_type = message.headers.get("content-type", "")
    declared = _CHARSET.search(content_type)
    if declared:
        try:
            return codecs.lookup(declared.group(1)).name
        except LookupError:
            pass  # charset que não existe: vale a regra de quem não declarou
    # Sem charset declarado: JSON é UTF-8 por definição; o resto é o padrão do HTTP.
    return "utf-8" if "json" in content_type.lower() else "iso-8859-1"


def _rewrite_body(message: http.Message, rule: RewriteRule) -> None:
    if not _is_text(message):
        return  # imagem, octet-stream etc.: regra de corpo não se aplica
    # Como no Charles, a mensagem segue descomprimida depois que uma regra de corpo a examina.
    message.decode(strict=False)
    content = message.raw_content or b""
    if not content and isinstance(message, http.Request):
        return  # requisição sem corpo continua sem corpo
    charset = _charset(message)
    text = content.decode(charset, "surrogateescape")
    replaced = replace_value(text, rule)
    if replaced is not None and replaced != text:
        message.content = replaced.encode(charset, "surrogateescape")


def apply_rule(rule: RewriteRule, flow: http.HTTPFlow, phase: Phase) -> None:
    if rule.kind in _URL_KINDS:
        if phase == "request":
            if rule.kind in _QUERY_KINDS:
                _rewrite_query(flow.request, rule)
            else:
                _rewrite_url_part(flow.request, rule)
        return
    message = flow.request if phase == "request" else flow.response
    if message is None:
        return
    if rule.kind in _HEADER_KINDS:
        _rewrite_headers(message, rule)
    elif rule.kind == "Body":
        _rewrite_body(message, rule)
    elif flow.response:  # Response Status
        _rewrite_status(flow.response, rule)


def _matches(rule_set: RewriteSet, flow: http.HTTPFlow) -> bool:
    """O conjunto vale para a URL como ela está agora (sem localizações, vale para todas)."""
    if not rule_set.enabled:
        return False
    return not rule_set.locations or any_matches(rule_set.locations, target_of(flow.request))


def _run(
    config: Rewrite,
    rule_set: RewriteSet,
    rules: list[RewriteRule],
    flow: http.HTTPFlow,
    phase: Phase,
) -> None:
    for rule in rules:
        apply_rule(rule, flow, phase)
        if config.debug:
            log.warning(
                "Rewrite %s › %s em %s (%s)", rule_set.name, rule, flow.request.pretty_host, phase
            )


def rewrite_request(config: Rewrite, flow: http.HTTPFlow) -> tuple[RewriteSet, ...]:
    """Aplica as regras de requisição e devolve os conjuntos que valeram para ela.

    Em duas passadas, como no Charles: primeiro as regras de URL de cada conjunto que casa
    com a URL naquele momento; depois as de cabeçalho e corpo dos conjuntos que casam com
    a URL já alterada. Quem casou em qualquer passada também vale na resposta.
    """
    if not config.enabled:
        return ()
    matched: list[RewriteSet] = []
    for rule_set in config.sets:
        if _matches(rule_set, flow):
            matched.append(rule_set)
            url_rules = [
                rule for rule in rule_set.rules if rule.enabled and rule.kind in _URL_KINDS
            ]
            _run(config, rule_set, url_rules, flow, "request")
    for rule_set in config.sets:
        if _matches(rule_set, flow):
            if rule_set not in matched:
                matched.append(rule_set)
            others = [
                rule
                for rule in rule_set.rules
                if rule.enabled and rule.on_request and rule.kind in (*_HEADER_KINDS, "Body")
            ]
            _run(config, rule_set, others, flow, "request")
    return tuple(matched)


def rewrite_response(
    config: Rewrite, flow: http.HTTPFlow, matched: tuple[RewriteSet, ...] | None
) -> None:
    """Aplica as regras de resposta dos conjuntos que valeram na requisição.

    Sem esse registro (`matched` None), compara de novo com a URL atual.
    """
    if not config.enabled:
        return
    for rule_set in config.sets:
        applies = _matches(rule_set, flow) if matched is None else rule_set in matched
        if rule_set.enabled and applies:
            rules = [
                rule
                for rule in rule_set.rules
                # O status só existe na resposta, marcada ou não a caixa.
                if rule.enabled and (rule.on_response or rule.kind == "Response Status")
            ]
            _run(config, rule_set, rules, flow, "response")
