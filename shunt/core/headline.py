"""O título de uma requisição em palavras, para o alto do detalhe: "Not found".

A frase é a do protocolo (fica como é, em inglês), em caixa de frase; a última palavra é o
destaque. Embaixo, a explicação do status quando há uma (STATUS_HINTS).
"""

from __future__ import annotations

from dataclasses import dataclass
from http import HTTPStatus

from ..i18n import tr
from .http_text import STATUS_HINTS


@dataclass(frozen=True)
class Headline:
    lead: str  # o começo, em texto normal ("Not")
    emphasis: str  # a última palavra, em destaque ("found")
    sentence: str  # a explicação, ou ""


def _split(phrase: str) -> tuple[str, str]:
    words = phrase.split()
    words = [words[0], *(word.lower() for word in words[1:])]
    return " ".join(words[:-1]), words[-1]


def headline(status: str, intercepted: bool = False) -> Headline:
    """O título de uma requisição pelo status que a lista mostra ("404", "erro", "")."""
    if intercepted:
        before = tr("antes de entregar") if status.isdigit() else tr("antes de enviar")
        return Headline(tr("Pausada"), before, tr("Um breakpoint a parou. Edite e continue."))
    if status == "erro":
        return Headline(tr("Sem"), tr("resposta"), tr("A conexão falhou antes da resposta."))
    if not status.isdigit():
        return Headline(tr("Esperando a"), tr("resposta"), "")
    code = int(status)
    try:
        lead, emphasis = _split(HTTPStatus(code).phrase)
    except ValueError:  # um código que o servidor inventou
        lead, emphasis = tr("Status"), status
    hint = STATUS_HINTS.get(code, "")
    return Headline(lead, emphasis, f"{hint[:1].upper()}{hint[1:]}." if hint else "")
