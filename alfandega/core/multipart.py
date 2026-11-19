"""Campos de texto de um corpo multipart/form-data, como pares nome/valor.

É o equivalente multipart de `http_text.form_pairs`/`with_form`, sobre o corpo como o
editor o guarda (str). Só campos de texto simples são editáveis. As outras partes
(arquivos, tipos que não são text/plain, partes sem nome de campo) também entram na lista
de pares, mas com um valor-marcador que começa com LOCKED e traz o número da parte:

    ("foto", "⟦parte 2⟧ arquivo gato.png, image/png (1234 caracteres)")

`with_form` reconhece o marcador pelo valor inteiro e devolve aquela parte exatamente
como estava; o resto do corpo (delimitadores, quebras de linha, cabeçalhos das partes,
preâmbulo e epílogo) também é copiado do original.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from email.message import Message
from email.parser import HeaderParser
from email.utils import collapse_rfc2231_value
from itertools import pairwise

from ..i18n import tr

Pair = tuple[str, str]

LOCKED = "⟦"

_PLAIN_ENCODINGS = ("", "7bit", "8bit", "binary")
_HEAD = re.compile(r"(?:[^\r\n]+\r?\n)*\r?\n")  # linhas de cabeçalho e a linha em branco


@dataclass(frozen=True)
class _Part:
    raw: str  # cabeçalhos, linha em branco e conteúdo, como no corpo
    head: str  # cabeçalhos e linha em branco ("" se a parte não for editável)
    name: str
    value: str  # conteúdo, ou o marcador da parte não editável


@dataclass(frozen=True)
class _Form:
    boundary: str
    newline: str
    preamble: str
    openings: tuple[str, ...]  # o delimitador que precede cada parte, como no corpo
    parts: tuple[_Part, ...]
    ending: str  # delimitador final e epílogo ("" se o corpo acaba sem delimitador final)


@dataclass(frozen=True)
class _Delimiter:
    start: int  # já na quebra de linha que precede o "--"
    end: int
    closing: bool
    newline: str  # a quebra depois da linha ("" no fim do corpo)


def is_locked(value: str) -> bool:
    """Diz se o valor de um par é o marcador de uma parte não editável."""
    return value.startswith(LOCKED)


def _param(message: Message, name: str, header: str) -> str | None:
    value = message.get_param(name, header=header)
    return None if value is None else collapse_rfc2231_value(value)


def boundary_of(content_type: str) -> str | None:
    """Delimitador de um Content-Type multipart/form-data; None se não for um ou não tiver."""
    message = Message()
    message["Content-Type"] = content_type
    if message.get_content_type() != "multipart/form-data":
        return None
    return _param(message, "boundary", "content-type") or None


def _lock_reason(message: Message, content: str) -> str:
    """Por que a parte não é editável; "" se for um campo de texto simples."""
    media = message.get_content_type()
    filename = message.get_filename()
    if filename is not None:
        return f"arquivo {filename}, {media}"
    name = message.get_param("name", header="content-disposition")
    if message.get_content_disposition() != "form-data" or name is None:
        return tr("parte sem nome de campo")
    encoding = str(message.get("Content-Transfer-Encoding", "")).strip().lower()
    if media != "text/plain" or encoding not in _PLAIN_ENCODINGS:
        return " ".join(filter(None, (media, encoding)))
    return tr("texto reservado") if is_locked(content) else ""


def _part(number: int, raw: str) -> _Part:
    head = _HEAD.match(raw)
    headers, content = (head.group(), raw[head.end() :]) if head else ("", raw)
    message = HeaderParser().parsestr(headers)
    name = _param(message, "name", "content-disposition") or ""
    reason = _lock_reason(message, content)
    if reason:
        marker = f"{LOCKED}parte {number}⟧ {reason} ({len(content)} caracteres)"
        return _Part(raw, "", name, marker)
    return _Part(raw, headers, name, content)


def _line_start(body: str, at: int) -> int | None:
    """Onde começa a quebra de linha que precede `at`; None se `at` não inicia uma linha."""
    if at == 0:
        return 0
    if body[at - 1] != "\n":
        return None
    return at - 2 if body[at - 2 : at - 1] == "\r" else at - 1


def _delimiters(body: str, boundary: str) -> list[_Delimiter]:
    """Linhas delimitadoras, da primeira até a final, cada uma com a quebra que a precede."""
    # A expressão começa pelo texto fixo para a busca ser rápida em corpos de muitos MB;
    # por isso o começo da linha é conferido à parte.
    line = re.compile(rf"--{re.escape(boundary)}(--)?[ \t]*(\r?\n|\Z)")
    found: list[_Delimiter] = []
    for match in line.finditer(body):
        start = _line_start(body, match.start())
        if start is None or (found and start < found[-1].end):
            continue
        found.append(_Delimiter(start, match.end(), bool(match.group(1)), match.group(2)))
        if match.group(1):
            break
    return found


def _parse(body: str, content_type: str) -> _Form:
    boundary = boundary_of(content_type)
    if boundary is None:
        raise ValueError(tr("O Content-Type não é multipart/form-data com boundary"))
    found = _delimiters(body, boundary)
    if not found:
        raise ValueError(
            tr("O corpo não é multipart: falta o delimitador --{boundary}").format(
                boundary=boundary
            )
        )
    last = found[-1]
    raws = [body[before.end : after.start] for before, after in pairwise(found)]
    tail = body[last.end :]
    # Sem delimitador final, o que sobra depois do último delimitador é a última parte.
    closed = last.closing or not tail
    openings = found[:-1] if closed else found
    return _Form(
        boundary=boundary,
        newline=found[0].newline or "\r\n",
        preamble=body[: found[0].start],
        openings=tuple(body[opening.start : opening.end] for opening in openings),
        parts=tuple(
            _part(number, raw) for number, raw in enumerate(raws if closed else [*raws, tail], 1)
        ),
        ending=body[last.start :] if closed else "",
    )


def form_pairs(body: str, content_type: str) -> list[Pair]:
    """Um par por parte, na ordem do corpo. Levanta ValueError se não for multipart.

    Campo de texto: (nome, conteúdo). Parte não editável: (nome, marcador), onde o
    marcador satisfaz `is_locked` e deve voltar a `with_form` sem alteração.
    """
    return [(part.name, part.value) for part in _parse(body, content_type).parts]


def _new_head(name: str, newline: str) -> str:
    if "\r" in name or "\n" in name:
        raise ValueError(tr("Nome de campo com quebra de linha: {name!r}").format(name=name))
    quoted = name.replace("\\", "\\\\").replace('"', '\\"')
    return f'Content-Disposition: form-data; name="{quoted}"{newline}{newline}'


def _led(delimiter: str, at_start: bool, newline: str) -> str:
    """Delimitador com a quebra de linha antes dele, que só o início do corpo dispensa."""
    return newline + delimiter if delimiter.startswith("--") and not at_start else delimiter


def _raw_part(pair: Pair, form: _Form, fields: dict[str, list[_Part]]) -> str:
    """Texto da parte de um par: a original intacta, a original editada ou uma nova."""
    name, value = pair
    if is_locked(value):
        original = next((part for part in form.parts if part.value == value), None)
        if original is None:
            raise ValueError(
                tr("Este valor não é de nenhuma parte do corpo: {value}").format(value=value)
            )
        return original.raw
    originals = fields.get(name)
    return (originals.pop(0).head if originals else _new_head(name, form.newline)) + value


def _checked(result: str, content_type: str, pairs: list[Pair]) -> str:
    """Levanta ValueError se o corpo novo não for lido de volta com os valores pedidos."""
    parsed = [part.value for part in _parse(result, content_type).parts]
    for (name, value), got in zip(pairs, parsed, strict=False):
        if got != value and not (is_locked(got) and is_locked(value)):
            raise ValueError(
                tr("O valor do campo {name!r} se confunde com o delimitador do multipart").format(
                    name=name
                )
            )
    if len(parsed) != len(pairs):
        raise ValueError(tr("Um dos valores se confunde com o delimitador do multipart"))
    return result


def with_form(body: str, content_type: str, pairs: list[Pair]) -> str:
    """Corpo com os campos trocados pelos pares dados, na ordem dos pares.

    O n-ésimo par de um nome reaproveita os cabeçalhos do n-ésimo campo de texto original
    com esse nome; nomes novos ganham uma parte nova e campos ausentes somem. Um par com
    marcador repõe a parte original inteira (o nome do par é ignorado). Levanta ValueError
    se o corpo não for multipart, se um marcador não for de nenhuma parte ou se um valor
    não puder ser lido de volta como foi dado (por conter o delimitador, por exemplo).
    """
    form = _parse(body, content_type)
    fields: dict[str, list[_Part]] = {}
    for part in form.parts:
        if not is_locked(part.value):
            fields.setdefault(part.name, []).append(part)
    fresh = f"--{form.boundary}{form.newline}"
    at_start = not form.preamble
    pieces = [form.preamble]
    for index, pair in enumerate(pairs):
        opening = form.openings[index] if index < len(form.openings) else fresh
        pieces.append(_led(opening, at_start and index == 0, form.newline))
        pieces.append(_raw_part(pair, form, fields))
    # Um corpo sem delimitador final continua sem ele, a não ser que fique sem parte alguma.
    ending = form.ending or ("" if pairs else f"--{form.boundary}--{form.newline}")
    pieces.append(_led(ending, at_start and not pairs, form.newline))
    return _checked("".join(pieces), content_type, pairs)
