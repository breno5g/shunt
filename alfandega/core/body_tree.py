"""Árvore expansível de um corpo JSON ou XML, como a aba de estrutura do Charles.

Folhas trazem o valor em `value`: strings JSON entre aspas, números, `true`, `false` e
`null` como no documento; texto e atributos XML sem aspas. Contêineres trazem um resumo
com o número de filhos diretos: `{3}` para objeto JSON, `[2]` para lista JSON e `<4>` para
elemento XML com atributos, texto misto ou elementos filhos.

Documentos enormes são cortados em MAX_NODES nós: cada contêiner cortado termina com um
nó "… mais N" (N filhos diretos de fora), e o resumo continua contando todos.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from xml.parsers import expat

from ..i18n import tr

MAX_NODES = 20_000
MAX_XML_CHARS = 10_000_000

_GENERIC_TYPES = ("", "text/plain", "application/octet-stream")


@dataclass(frozen=True)
class TreeNode:
    name: str  # chave, índice "[0]", nome do elemento, "@atributo", "#text"
    value: str  # valor escalar formatado, ou o resumo do contêiner ("{3}", "[2]", "<4>")
    children: tuple[TreeNode, ...] = ()


@dataclass
class _Open:
    """Contêiner em construção: os filhos entram um a um, sem recursão."""

    name: str
    brackets: str
    left: int = 0  # filhos diretos que ficaram (ou ainda estão) de fora
    children: list[TreeNode] = field(default_factory=list)

    def close(self) -> TreeNode:
        total = len(self.children) + self.left
        rest = (TreeNode(tr("… mais {count}").format(count=self.left), ""),) if self.left else ()
        summary = f"{self.brackets[0]}{total}{self.brackets[1]}"
        return TreeNode(self.name, summary, (*self.children, *rest))


class _Object(list[tuple[str, object]]):
    """Pares de um objeto JSON: mantém a ordem e as chaves repetidas."""


class _Number(str):
    """Número JSON como escrito no documento (1.50 e 1E400 não mudam)."""


def _reject_constant(name: str) -> None:
    raise ValueError(tr("{name} não existe em JSON").format(name=name))


def _scalar(data: object) -> str:
    return str(data) if isinstance(data, _Number) else json.dumps(data, ensure_ascii=False)


def _opened(name: str, data: _Object | list[object]) -> tuple[_Open, Iterator[tuple[str, object]]]:
    if isinstance(data, _Object):
        return _Open(name, "{}", len(data)), iter(data)
    return _Open(name, "[]", len(data)), ((f"[{i}]", item) for i, item in enumerate(data))


def _json_node(name: str, data: object) -> TreeNode:
    if not isinstance(data, list):
        return TreeNode(name, _scalar(data))
    budget = MAX_NODES - 1
    stack = [_opened(name, data)]
    while True:
        top, pending = stack[-1]
        if top.left and budget > 0:
            child_name, child = next(pending)
            top.left -= 1
            budget -= 1
            if isinstance(child, list):
                stack.append(_opened(child_name, child))
            else:
                top.children.append(TreeNode(child_name, _scalar(child)))
            continue
        node = stack.pop()[0].close()
        if not stack:
            return node
        stack[-1][0].children.append(node)


def json_tree(text: str) -> TreeNode:
    """Levanta ValueError se o texto não for JSON."""
    try:
        data = json.loads(
            text.removeprefix("\ufeff"),
            object_pairs_hook=_Object,
            parse_int=_Number,
            parse_float=_Number,
            parse_constant=_reject_constant,
        )
    except RecursionError:
        # O json da biblioteca padrão desiste por volta de dezenas de milhares de níveis.
        raise ValueError(tr("JSON aninhado demais para exibir em árvore")) from None
    except ValueError as error:
        raise ValueError(tr("O corpo não é JSON válido: {error}").format(error=error)) from error
    return _json_node("JSON", data)


class _XmlBuilder:
    """Monta a árvore a partir dos eventos do expat, com uma pilha em vez de recursão."""

    def __init__(self) -> None:
        self._budget = MAX_NODES
        self._stack = [_Open("", "<>")]
        self._text: list[str] = []
        self._skipping = 0  # profundidade dentro de um elemento que ficou de fora

    def start(self, name: str, attributes: dict[str, str]) -> None:
        self._flush_text()
        if self._skipping or self._budget <= 0:
            if not self._skipping:
                self._stack[-1].left += 1
            self._skipping += 1
            return
        self._budget -= 1
        self._stack.append(_Open(name, "<>"))
        for key, value in attributes.items():
            self._add(TreeNode(f"@{key}", value))

    def end(self, name: str) -> None:
        self._flush_text()
        if self._skipping:
            self._skipping -= 1
            return
        element = self._stack.pop()
        self._stack[-1].children.append(_element(element))

    def text(self, data: str) -> None:
        if not self._skipping:
            self._text.append(data)

    def skipped_entity(self, name: str, is_parameter: bool) -> None:
        # Entidade de uma DTD externa (que nunca é buscada): fica como foi escrita.
        self.text(f"&{name};")

    def root(self) -> TreeNode:
        return self._stack[0].children[0]

    def _flush_text(self) -> None:
        text = "".join(self._text).strip()
        self._text.clear()
        if text:
            self._add(TreeNode("#text", text))

    def _add(self, node: TreeNode) -> None:
        top = self._stack[-1]
        if self._budget > 0:
            self._budget -= 1
            top.children.append(node)
        else:
            top.left += 1


def _element(element: _Open) -> TreeNode:
    """Elemento só com texto (ou vazio) vira folha; os outros viram contêiner."""
    if element.left or len(element.children) > 1:
        return element.close()
    only = element.children[0] if element.children else TreeNode("#text", "")
    return TreeNode(element.name, only.value) if only.name == "#text" else element.close()


def _reject_entity(*_declaration: object) -> None:
    raise ValueError(tr("XML com declaração de entidade (DTD) não é exibido em árvore"))


def xml_tree(text: str) -> TreeNode:
    """Levanta ValueError se o texto não for XML bem formado.

    O XML vem da rede: nada externo é lido (DTD ou entidade), declarações de entidade são
    recusadas (bombas de expansão) e a entrada tem tamanho máximo. Os nomes aparecem como
    no documento ("soap:Envelope"); comentários e instruções de processamento ficam de fora.
    """
    if len(text) > MAX_XML_CHARS:
        raise ValueError(
            tr("XML grande demais para exibir em árvore ({len} caracteres)").format(len=len(text))
        )
    builder = _XmlBuilder()
    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    parser.CharacterDataHandler = builder.text
    parser.SkippedEntityHandler = builder.skipped_entity
    parser.EntityDeclHandler = _reject_entity
    try:
        parser.Parse(text.removeprefix("\ufeff"), True)
    except (expat.ExpatError, UnicodeError) as error:
        raise ValueError(
            tr("O corpo não é XML bem formado: {error}").format(error=error)
        ) from error
    return builder.root()


def _parser_for(text: str, content_type: str) -> Callable[[str], TreeNode] | None:
    media = content_type.partition(";")[0].strip().lower()
    if media == "application/json" or media.endswith("+json"):
        return json_tree
    if media in ("text/xml", "application/xml") or media.endswith("+xml"):
        return xml_tree
    if media not in _GENERIC_TYPES:
        return None
    first = text.lstrip("\ufeff \t\r\n")[:1]
    return {"{": json_tree, "[": json_tree, "<": xml_tree}.get(first)


def body_tree(text: str, content_type: str) -> TreeNode | None:
    """Árvore do corpo conforme o Content-Type; None se não for JSON nem XML válido.

    Sem tipo, ou com um tipo genérico (text/plain, application/octet-stream), decide pelo
    primeiro caractere que não é espaço.
    """
    parse = _parser_for(text, content_type)
    if parse is None:
        return None
    try:
        return parse(text)
    except ValueError:
        return None
