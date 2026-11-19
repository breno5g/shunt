"""Texto editável de uma mensagem HTTP e suas partes estruturadas.

Formato: linha inicial, cabeçalhos, linha em branco, corpo. As funções `with_*`
devolvem um novo texto com só aquela parte trocada, para os editores em tabela.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..i18n import tr
from . import multipart

Pair = tuple[str, str]

# O que cada status quer dizer, em uma frase, para quem não lembra de cor.
STATUS_HINTS = {
    201: "criado",
    204: tr("deu certo, sem corpo na resposta"),
    206: tr("só um pedaço do conteúdo (Range)"),
    301: tr("mudou de endereço para sempre"),
    302: tr("redirecionamento temporário"),
    304: tr("a cópia em cache do cliente continua valendo"),
    307: tr("redirecionamento temporário, com o mesmo método"),
    308: tr("redirecionamento permanente, com o mesmo método"),
    400: tr("requisição malformada"),
    401: tr("falta autenticação, ou ela é inválida"),
    403: tr("autenticado, mas sem permissão"),
    404: tr("o servidor não achou o recurso"),
    405: tr("método não aceito neste endereço"),
    408: tr("o servidor cansou de esperar a requisição"),
    409: tr("conflito com o estado atual do recurso"),
    410: tr("existia e foi removido de vez"),
    413: tr("corpo grande demais"),
    415: tr("tipo de conteúdo não aceito"),
    422: tr("entendido, mas com dados inválidos"),
    429: tr("requisições demais: limite de taxa"),
    500: tr("erro interno do servidor"),
    502: tr("o intermediário recebeu uma resposta inválida do servidor de origem"),
    503: tr("servidor indisponível ou sobrecarregado"),
    504: tr("o intermediário não recebeu resposta a tempo"),
}


def status_line(code: int, reason: str) -> str:
    """ "404 Not Found — o servidor não achou o recurso"; sem explicação se o status é óbvio."""
    hint = STATUS_HINTS.get(code)
    return f"{code} {reason} — {hint}" if hint else f"{code} {reason}"


@dataclass(frozen=True)
class MessageText:
    first_line: str
    headers: tuple[Pair, ...]
    body: str

    def render(self) -> str:
        headers = "".join(f"{name}: {value}\n" for name, value in self.headers)
        return f"{self.first_line}\n{headers}\n{self.body}"

    def header(self, name: str) -> str:
        return next((v for n, v in self.headers if n.lower() == name.lower()), "")

    def with_header(self, name: str, value: str | None) -> MessageText:
        """Troca o cabeçalho (ou remove com None); acrescenta no fim se não existia."""
        kept = tuple(pair for pair in self.headers if pair[0].lower() != name.lower())
        position = next(
            (i for i, pair in enumerate(self.headers) if pair[0].lower() == name.lower()),
            len(kept),
        )
        added = () if value is None else ((name, value),)
        return replace(self, headers=(*kept[:position], *added, *kept[position:]))


def parse(text: str) -> MessageText:
    """Levanta ValueError se algum cabeçalho não tiver o formato "Nome: valor"."""
    # Só o cabeçalho é normalizado: o corpo pode depender de CRLF (multipart).
    head, *rest = re.split(r"\r?\n\r?\n", text, maxsplit=1)
    first, *lines = head.splitlines() or [""]
    headers: list[Pair] = []
    for line in lines:
        name, separator, value = line.partition(":")
        if not separator or not name.strip():
            raise ValueError(tr("Cabeçalho inválido: {line!r}").format(line=line))
        headers.append((name.strip(), value.strip()))
    return MessageText(first, tuple(headers), rest[0] if rest else "")


def _request_line(message: MessageText) -> tuple[str, str, str]:
    parts = message.first_line.split()
    if len(parts) < 2:
        raise ValueError(tr("A primeira linha deve ser: MÉTODO URL"))
    return parts[0], parts[1], " ".join(parts[2:])


def query_pairs(message: MessageText) -> list[Pair]:
    return parse_qsl(urlsplit(_request_line(message)[1]).query, keep_blank_values=True)


def with_query(message: MessageText, pairs: list[Pair]) -> MessageText:
    method, url, version = _request_line(message)
    new_url = urlunsplit(urlsplit(url)._replace(query=urlencode(pairs)))
    return replace(
        message, first_line=" ".join(part for part in (method, new_url, version) if part)
    )


def cookie_pairs(message: MessageText) -> list[Pair]:
    """Cookies do cabeçalho Cookie de uma requisição."""
    cookies = (part.strip().partition("=") for part in message.header("Cookie").split(";"))
    return [(name, value) for name, _, value in cookies if name]


def with_cookies(message: MessageText, pairs: list[Pair]) -> MessageText:
    value = "; ".join(f"{name}={value}" for name, value in pairs)
    return message.with_header("Cookie", value or None)


def is_form(message: MessageText) -> bool:
    return message.header("Content-Type").lower().startswith("application/x-www-form-urlencoded")


def form_pairs(message: MessageText) -> list[Pair]:
    """Campos de um formulário urlencoded ou multipart (ValueError se o multipart for inválido).

    No multipart, arquivos e partes binárias vêm com um valor-marcador (multipart.LOCKED).
    """
    content_type = message.header("Content-Type")
    if multipart.boundary_of(content_type):
        return multipart.form_pairs(message.body, content_type)
    return parse_qsl(message.body, keep_blank_values=True)


def with_form(message: MessageText, pairs: list[Pair]) -> MessageText:
    content_type = message.header("Content-Type")
    if multipart.boundary_of(content_type):
        return replace(message, body=multipart.with_form(message.body, content_type, pairs))
    return replace(message, body=urlencode(pairs))


def with_pretty_json(message: MessageText) -> MessageText:
    """Corpo JSON reindentado. Levanta ValueError se o corpo não for JSON."""
    try:
        body = json.dumps(json.loads(message.body), indent=2, ensure_ascii=False)
    except ValueError as error:
        raise ValueError(tr("O corpo não é JSON válido: {error}").format(error=error)) from error
    return replace(message, body=body)
