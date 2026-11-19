"""Validate: manda um corpo gravado ao validador Nu do W3C e lista os problemas.

Usa a API JSON do validador (POST do documento com o Content-Type dele e `?out=json`),
que confere HTML, XHTML, CSS e SVG.
"""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.client import HTTPMessage
from typing import IO
from urllib.parse import urlsplit, urlunsplit

from ..i18n import tr

W3C_VALIDATOR = "https://validator.w3.org/nu/"
MAX_REPLY_BYTES = 2_000_000

_USER_AGENT = "alfandega-validate"  # genérico de propósito: nada da máquina ou do usuário
_SUPPORTED = ("text/html", "application/xhtml+xml", "text/css", "image/svg+xml")
_UNEXPECTED = tr("O validador devolveu uma resposta inesperada")


@dataclass(frozen=True)
class ValidationMessage:
    severity: str  # "erro", "aviso" ou "info"
    line: int | None
    column: int | None
    message: str
    extract: str


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """O documento só vai ao endereço pedido: nenhum redirecionamento é seguido."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        fp.close()
        raise ValueError(tr("ele redirecionou para {newurl}").format(newurl=newurl))


def _url(endpoint: str) -> str:
    parts = urlsplit(endpoint)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(tr("Endereço de validador inválido: {endpoint}").format(endpoint=endpoint))
    return urlunsplit(parts._replace(query="out=json", fragment=""))


def _post(url: str, content: bytes, content_type: str, timeout: float) -> bytes:
    headers = {"Content-Type": content_type, "User-Agent": _USER_AGENT}
    request = urllib.request.Request(url, data=content, headers=headers, method="POST")
    try:
        # shortcut: o timeout vale por operação de rede, não para a resposta inteira;
        # trocar por um prazo total se um validador lento demais virar problema.
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=timeout) as reply:
            body = reply.read(MAX_REPLY_BYTES + 1)
    except urllib.error.HTTPError as error:
        error.close()
        raise ValueError(tr("O validador respondeu HTTP {code}").format(code=error.code)) from error
    except (OSError, http.client.HTTPException, ValueError) as error:
        if isinstance(getattr(error, "reason", error), TimeoutError):
            raise ValueError(
                tr("O validador não respondeu em {timeout:g} s").format(timeout=timeout)
            ) from error
        raise ValueError(
            tr("Não foi possível falar com o validador: {error}").format(error=error)
        ) from error
    if len(body) > MAX_REPLY_BYTES:
        raise ValueError(tr("A resposta do validador é grande demais"))
    return body


def _severity(item: dict[str, object]) -> str:
    kind = item.get("type")
    if kind == "info":
        # A documentação escreve "subtype"; o serviço responde "subType".
        return "aviso" if item.get("subType", item.get("subtype")) == "warning" else "info"
    if kind in ("error", "non-document-error"):
        return "erro"
    raise ValueError(_UNEXPECTED)


def _position(item: dict[str, object], first: str, last: str) -> int | None:
    value = item.get(first, item.get(last))
    return value if isinstance(value, int) else None


def _message(item: dict[str, object]) -> ValidationMessage:
    line = _position(item, "firstLine", "lastLine")
    return ValidationMessage(
        severity=_severity(item),
        line=line,
        column=None if line is None else _position(item, "firstColumn", "lastColumn"),
        message=str(item.get("message", "")),
        extract=str(item.get("extract", "")),
    )


def _messages(reply: bytes) -> list[ValidationMessage]:
    try:
        data = json.loads(reply)
    except (ValueError, RecursionError) as error:
        raise ValueError(_UNEXPECTED) from error
    items = data.get("messages") if isinstance(data, dict) else None
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise ValueError(_UNEXPECTED)
    return [_message(item) for item in items]


def validate(
    content: bytes, content_type: str, endpoint: str = W3C_VALIDATOR, timeout: float = 20
) -> list[ValidationMessage]:
    """Problemas que o validador encontrou no documento, na ordem em que ele os lista.

    O corpo vai a um serviço de terceiros (por padrão, o do W3C). Levanta ValueError, com
    mensagem pronta para a tela, se o tipo não for HTML, XHTML, CSS ou SVG ou se a
    consulta falhar (rede, prazo, status HTTP, redirecionamento, resposta inesperada).
    """
    media = content_type.partition(";")[0].strip().lower()
    if media not in _SUPPORTED:
        shown = media or tr("conteúdo sem tipo")
        raise ValueError(
            tr("O validador só confere HTML, XHTML, CSS e SVG, não {shown}").format(shown=shown)
        )
    return _messages(_post(_url(endpoint), content, content_type, timeout))
