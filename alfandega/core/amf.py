"""Árvore de um pacote AMF (Action Message Format, o remoting de Flash/Flex), como o Charles
mostra corpos `application/x-amf`, e edição dos valores escalares do pacote.

A raiz "AMF" traz a versão, os cabeçalhos (nome, obrigatório, valor) e as mensagens (alvo,
resposta, valor). Os valores seguem a apresentação do JSON em body_tree: strings entre aspas;
números, `true`, `false`, `null` e `undefined` sem aspas; objetos com `{n}` e listas com `[n]`,
precedidos da classe quando há uma (`com.acme.Cliente {3}`, `Vector.<int> [2]`). Datas saem em
ISO 8601 UTC e ByteArray como tamanho mais o começo em hexadecimal.

Referências (AMF0 e AMF3) aparecem resolvidas: o valor referenciado é mostrado de novo. Uma
referência a um ancestral (ciclo) vira uma folha que aponta para ele.

O corpo vem da rede: a profundidade é limitada por MAX_DEPTH, nenhum tamanho declarado é aceito
sem caber no que resta do corpo e a árvore é cortada em body_tree.MAX_NODES nós, com "… mais N"
como no JSON. Objetos externalizáveis de classes desconhecidas não têm formato decodificável: a
leitura da mensagem para ali, com uma folha explicando.

Edição (amf_fields, amf_with_fields): cada texto, número, booleano, data e XML que aparece na
árvore é um campo, com um caminho como `mensagens[0].valor.body.source[2].nome` (`[i]` para
índices, `.nome` para nomes que são uma palavra, `["a.b"]` em JSON para os outros). Um valor
alcançado por referência é o mesmo objeto: só vira campo onde aparece pela primeira vez. Não
são campos null, undefined, ByteArray, contêineres, referências, o que um externalizável
ilegível esconde e o que passa dos limites da árvore. Trocar um valor reescreve só os bytes
dele; o resto do pacote continua idêntico, salvo os tamanhos e índices que a troca invalida:

- o tamanho de 32 bits do valor de cada cabeçalho e mensagem, se estava certo (0xFFFFFFFF e
  outros tamanhos errados, como o 1 do BlazeDS, ficam como estão). Não há outro tamanho que
  envolva valores: listas, objetos, vetores e dicionários declaram contagens, e os tamanhos de
  string, XML e ByteArray são do próprio valor;
- a tabela de strings AMF3, que ignora a string vazia: uma string que fica vazia, ou deixa de
  ser, muda o índice das seguintes, e as referências a elas são renumeradas. Uma string que se
  repete por referência não pode ficar vazia (o AMF3 não referencia a vazia), e uma que também
  serve de nome (classe, membro, chave) ou que está num valor com externalizável ilegível (pode
  haver referências escondidas nele) não é editável.
"""

from __future__ import annotations

import json
import math
import re
import struct
from bisect import bisect_left
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from itertools import accumulate
from typing import NoReturn

from alfandega.core import body_tree
from alfandega.core.body_tree import TreeNode

from ..i18n import tr

MAX_DEPTH = 100

_VERSIONS = (0, 1, 3)  # 1 não existe na especificação, mas o Flash Media Server envia
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_PREVIEW_BYTES = 16
_MAX_LABEL = 200
_MAX_PATH = 1000  # cada nível repete o caminho do pai: sem limite, nomes enormes estouram memória
_MAX_U28 = 0x0FFFFFFF  # maior tamanho de string ou XML no AMF3

_CONSTANTS0 = {0x05: "null", 0x06: "undefined", 0x0D: "unsupported"}
_CONTAINERS0 = (0x03, 0x08, 0x0A, 0x10)
_CONSTANTS3 = {0x00: "undefined", 0x01: "null", 0x02: "false", 0x03: "true"}
_LEAVES3 = (0x07, 0x08, 0x0B, 0x0C)  # XMLDocument, Date, XML e ByteArray
_NUMBER_VECTORS3 = {0x0D: "int", 0x0E: "uint", 0x0F: "Number"}
_LAST_MARKER3 = 0x11

_WORD = re.compile(r"\w+")
_INTEGER = re.compile(r"[+-]?[0-9]+")
_DECIMAL = re.compile(r"[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?")
_SPECIAL_NUMBERS = {"NaN": math.nan, "Infinity": math.inf, "-Infinity": -math.inf}

# Externalizáveis do Flex que só embrulham um valor: classe -> nome da propriedade embrulhada.
_WRAPPERS = {
    "flex.messaging.io.ArrayCollection": "source",
    "flex.messaging.io.ArrayList": "source",
    "flex.messaging.io.ObjectProxy": "object",
}

# Mensagens compactas do BlazeDS: cada classe da hierarquia escreve seus bytes de flags e depois
# um valor por bit ligado, nesta ordem. Uma tupla de nomes por byte de flags.
_ABSTRACT_MESSAGE = (
    ("body", "clientId", "destination", "headers", "messageId", "timestamp", "timeToLive"),
    ("clientIdBytes", "messageIdBytes"),
)
_ASYNC_MESSAGE = (("correlationId", "correlationIdBytes"),)
_SMALL_MESSAGES: dict[str, tuple[tuple[tuple[str, ...], ...], ...]] = {
    "DSA": (_ABSTRACT_MESSAGE, _ASYNC_MESSAGE),
    "DSK": (_ABSTRACT_MESSAGE, _ASYNC_MESSAGE, ()),
    "DSC": (_ABSTRACT_MESSAGE, _ASYNC_MESSAGE, (("operation",),)),
}


@dataclass(frozen=True)
class AmfField:
    path: str  # caminho legível e estável, único no pacote: "mensagens[0].valor.source[2].nome"
    kind: str  # "texto", "número", "inteiro", "booleano", "data" ou "xml"
    value: str  # como o usuário vê e edita: texto sem aspas, data em ISO 8601 UTC


@dataclass(slots=True)
class _Box:
    """Contêiner decodificado.

    Entra nas tabelas de referência antes de receber os itens, então um ciclo no pacote vira
    um ciclo aqui; quem o desfaz é a montagem da árvore.
    """

    brackets: str
    label: str = ""  # classe ou tipo, mostrado antes do resumo
    items: list[tuple[str, _Box | str]] = field(default_factory=list)  # str: folha já formatada
    left: int = 0  # itens lidos depois do limite de nós: só contados
    path: str | None = None  # onde ele apareceu primeiro; None: nada dentro dele é editável


@dataclass(frozen=True)
class _Traits:
    class_name: str
    externalizable: bool
    dynamic: bool
    members: tuple[str, ...]


@dataclass(slots=True, eq=False)
class _Payload:
    """Valor de um cabeçalho ou de uma mensagem: o tamanho declarado e a tabela de strings."""

    length_at: int  # posição do tamanho de 32 bits
    start: int
    declared: int
    end: int = 0
    halted: bool = False  # parou num externalizável ilegível: há bytes que não foram lidos
    strings: list[int] = field(default_factory=list)  # início de cada string da tabela AMF3
    references: list[tuple[int, int, int]] = field(default_factory=list)  # início, fim, índice
    named: set[int] = field(default_factory=set)  # strings da tabela usadas como nome


@dataclass(frozen=True)
class _Edit:
    """Valor editável: o trecho [start, end) do corpo e como recodificá-lo a partir do texto."""

    kind: str
    value: str
    start: int
    end: int
    encode: Callable[[str], bytes]
    strings: _Payload | None = None  # string AMF3: o valor em cuja tabela de strings ela está


type _Change = tuple[str, _Edit, str]  # caminho, valor editável, texto novo
type _Splice = tuple[int, int, bytes]  # trecho [início, fim) do corpo e o que entra no lugar


class _Halt(Exception):
    """A leitura parou de propósito; o que já foi lido continua na árvore."""


@dataclass
class _Open:
    """Contêiner em montagem na árvore final: os filhos entram um a um, sem recursão."""

    name: str
    box: _Box
    children: list[TreeNode] = field(default_factory=list)

    def close(self) -> TreeNode:
        total = len(self.box.items) + self.box.left
        left = total - len(self.children)
        rest = (TreeNode(tr("… mais {count}").format(count=left), ""),) if left else ()
        summary = f"{self.box.label} {self.box.brackets[0]}{total}{self.box.brackets[1]}"
        return TreeNode(self.name, summary.lstrip(), (*self.children, *rest))


def _short(text: str) -> str:
    """Nomes vindos do pacote que se repetem a cada nó não podem crescer sem limite."""
    return text if len(text) <= _MAX_LABEL else f"{text[:_MAX_LABEL]}…"


def _quoted(text: str) -> str:
    return json.dumps(text, ensure_ascii=False)


def _join(path: str | None, name: str | int) -> str | None:
    """Caminho de um item dentro de `path`; None se passar de _MAX_PATH caracteres."""
    if path is None:
        return None
    if isinstance(name, int):
        step = f"[{name}]"
    elif len(name) > _MAX_PATH:  # nem vale citar em JSON
        return None
    elif _WORD.fullmatch(name):
        step = f".{name}" if path else name
    else:
        step = f"[{_quoted(name)}]"
    joined = path + step
    return joined if len(joined) <= _MAX_PATH else None


def _boolean(value: int) -> str:
    return "true" if value else "false"


def _number(value: float) -> str:
    if math.isfinite(value):
        return repr(value)
    if math.isnan(value):
        return "NaN"
    return "Infinity" if value > 0 else "-Infinity"


def _iso_date(milliseconds: float) -> str | None:
    """A data em ISO 8601 UTC; None fora do alcance de datetime."""
    try:
        moment = _EPOCH + timedelta(milliseconds=milliseconds)
    except (ValueError, OverflowError):
        return None
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _bytes(data: bytes) -> str:
    if not data:
        return "0 bytes"
    more = " …" if len(data) > _PREVIEW_BYTES else ""
    return f"{len(data)} bytes: {data[:_PREVIEW_BYTES].hex(' ')}{more}"


def _cycle(stack: list[_Open], level: int) -> str:
    up = len(stack) - level
    unit = tr("nível") if up == 1 else tr("níveis")
    return tr("referência circular a {short} ({up} {unit} acima)").format(
        short=_short(stack[level].name), up=up, unit=unit
    )


def _tree(name: str, root: _Box) -> TreeNode:
    """Monta os TreeNode sem recursão, como o body_tree.

    Uma referência repetida é expandida de novo, um ancestral referenciado vira folha e tudo
    para em MAX_NODES nós.
    """
    budget = body_tree.MAX_NODES - 1
    stack = [_Open(name, root)]
    levels = {id(root): 0}  # contêineres abertos -> posição na pilha
    while True:
        top = stack[-1]
        taken = len(top.children)
        if taken < len(top.box.items) and budget > 0:
            budget -= 1
            child_name, child = top.box.items[taken]
            if isinstance(child, str):
                top.children.append(TreeNode(child_name, child))
            elif id(child) in levels:
                top.children.append(TreeNode(child_name, _cycle(stack, levels[id(child)])))
            else:
                levels[id(child)] = len(stack)
                stack.append(_Open(child_name, child))
            continue
        del levels[id(top.box)]
        node = stack.pop().close()
        if not stack:
            return node
        stack[-1].children.append(node)


# --- Texto digitado -> bytes; ValueError com a explicação, sem o caminho ---


def _parse_double(text: str) -> float:
    text = text.strip()
    if text in _SPECIAL_NUMBERS:
        return _SPECIAL_NUMBERS[text]
    if not _DECIMAL.fullmatch(text):
        raise ValueError(
            tr("{quoted} não é um número (ex.: 1, -2.5, 1e3, NaN, Infinity)").format(
                quoted=_quoted(text)
            )
        )
    number = float(text)
    if math.isinf(number):
        raise ValueError(tr("{text} não cabe num número de 64 bits").format(text=text))
    return number


def _parse_integer(text: str, low: int, high: int) -> int:
    text = text.strip()
    if not _INTEGER.fullmatch(text):
        raise ValueError(tr("{quoted} não é um inteiro").format(quoted=_quoted(text)))
    if len(text) > 20 or not low <= int(text) <= high:
        raise ValueError(
            tr("{text} está fora do intervalo deste inteiro ({low} a {high})").format(
                text=text, low=low, high=high
            )
        )
    return int(text)


def _parse_boolean(text: str) -> bool:
    text = text.strip()
    if text not in ("true", "false"):
        raise ValueError(tr("{quoted} não é true nem false").format(quoted=_quoted(text)))
    return text == "true"


def _parse_date(text: str) -> float:
    try:
        moment = datetime.fromisoformat(text.strip())
        if moment.tzinfo is None:  # sem fuso, o instante é ambíguo
            raise ValueError
        return (moment.astimezone(UTC) - _EPOCH) / timedelta(milliseconds=1)
    except (ValueError, OverflowError):
        example = "2023-11-14T22:13:20.123Z"
        raise ValueError(
            tr("{quoted} não é uma data ISO 8601 com fuso (ex.: {example})").format(
                quoted=_quoted(text), example=example
            )
        ) from None


def _utf8(text: str) -> bytes:
    """UTF-8 estrito: a tolerância a pares substitutos do BlazeDS é só na leitura."""
    try:
        return text.encode()
    except UnicodeEncodeError:
        raise ValueError(tr("o texto tem uma metade solta de par substituto")) from None


def _u29_bytes(value: int) -> bytes:
    """Inteiro de 0 a 2^29 - 1 no formato variável, sempre na forma mais curta."""
    if value >= 0x200000:  # quatro bytes: o último leva 8 bits
        high = [value >> 22 | 0x80, value >> 15 & 0x7F | 0x80, value >> 8 & 0x7F | 0x80]
        return bytes([*high, value & 0xFF])
    head = [value >> shift & 0x7F | 0x80 for shift in (14, 7) if value >> shift]
    return bytes([*head, value & 0x7F])


def _encode_double(text: str) -> bytes:
    return struct.pack(">d", _parse_double(text))


def _encode_date(text: str) -> bytes:
    return struct.pack(">d", _parse_date(text))


def _encode_boolean0(text: str) -> bytes:
    return bytes([_parse_boolean(text)])


def _encode_boolean3(text: str) -> bytes:
    """No AMF3 o valor é o próprio marcador."""
    return b"\x03" if _parse_boolean(text) else b"\x02"


def _encode_integer3(text: str) -> bytes:
    """Inteiro AMF3, de 29 bits com sinal; fora disso teria de virar double, que é outro tipo."""
    return _u29_bytes(_parse_integer(text, -(2**28), 2**28 - 1) & 0x1FFFFFFF)


def _encode_integer(form: str, low: int, high: int, text: str) -> bytes:
    return struct.pack(form, _parse_integer(text, low, high))


_VECTOR_INTEGERS = {
    0x0D: partial(_encode_integer, ">i", -(2**31), 2**31 - 1),
    0x0E: partial(_encode_integer, ">I", 0, 2**32 - 1),
}


def _encode_envelope_text(text: str) -> bytes:
    """Nome de cabeçalho, alvo e resposta: 16 bits de tamanho, sem versão longa."""
    data = _utf8(text)
    if len(data) > 0xFFFF:
        raise ValueError(
            tr("o texto tem {len} bytes em UTF-8 e aqui cabem no máximo 65535").format(
                len=len(data)
            )
        )
    return len(data).to_bytes(2) + data


def _encode_string0(text: str) -> bytes:
    """String AMF0 com o marcador, que vira o de string longa (0x0C) passando de 65535 bytes."""
    data = _utf8(text)
    if len(data) <= 0xFFFF:
        return b"\x02" + len(data).to_bytes(2) + data
    return b"\x0c" + len(data).to_bytes(4) + data


def _encode_long0(marker: int, text: str) -> bytes:
    """String longa ou documento XML do AMF0: mantém o marcador, mesmo se o texto encurtar."""
    data = _utf8(text)
    return bytes([marker]) + len(data).to_bytes(4) + data


def _encode_vr(text: str) -> bytes:
    """String ou XML do AMF3: tamanho em U29 com o bit de valor em linha, depois os bytes."""
    data = _utf8(text)
    if len(data) > _MAX_U28:
        raise ValueError(
            tr("o texto tem {len} bytes; o AMF3 aceita no máximo {MAX_U28}").format(
                len=len(data), MAX_U28=_MAX_U28
            )
        )
    return _u29_bytes(len(data) << 1 | 1) + data


class _Reader:
    """Lê o pacote para _Box; cada valor vai direto para o contêiner dele.

    Assim o que já foi lido sobrevive a um _Halt, e um objeto já está no lugar quando um filho
    o referencia. De quebra anota os valores editáveis e o que uma edição pode invalidar.
    """

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0
        self._room = body_tree.MAX_NODES  # itens que ainda podem aparecer na árvore
        self._void = _Box("")  # recebe o que é lido depois do limite
        self._leaves: dict[str, str] = {}  # uma string referenciada mil vezes é uma folha só
        self._objects0: list[_Box] = []
        self._strings: list[str] = []
        self._objects: list[_Box | str] = []
        self._traits: list[_Traits] = []
        self._payload = _Payload(0, 0, 0)  # o valor em leitura
        self.payloads: list[_Payload] = []
        self.edits: dict[str, _Edit] = {}  # caminho -> valor editável, na ordem do documento

    def packet(self) -> _Box:
        version = self._u16()
        if version not in _VERSIONS:
            raise ValueError(
                tr("O corpo não é AMF: versão {version} desconhecida").format(version=version)
            )
        root = _Box("{}", path="")
        self._add(root, tr("versão"), str(version))
        headers = self._child(root, tr("cabeçalhos"), "[]")
        messages = self._child(root, "mensagens", "[]")
        try:
            for index in range(self._u16()):
                self._header(self._child(headers, index, "{}"))
            for index in range(self._u16()):
                self._message(self._child(messages, index, "{}"))
        except _Halt:
            self._add(
                root, "…", tr("leitura interrompida: não dá para saber onde a mensagem termina")
            )
            return root
        if self._pos < len(self._data):
            extra = len(self._data) - self._pos
            raise ValueError(
                tr("O corpo não é AMF válido: sobram {extra} bytes depois do pacote").format(
                    extra=extra
                )
            )
        return root

    def _header(self, entry: _Box) -> None:
        self._add(entry, "nome", *self._envelope_text())
        start = self._pos
        must = _boolean(self._u8())
        self._add(
            entry, tr("obrigatório"), must, self._edit("booleano", must, start, _encode_boolean0)
        )
        self._body(entry)

    def _message(self, entry: _Box) -> None:
        self._add(entry, "alvo", *self._envelope_text())
        self._add(entry, "resposta", *self._envelope_text())
        self._body(entry)

    def _envelope_text(self) -> tuple[str, _Edit | None]:
        start = self._pos
        text = self._text(self._u16())
        return _quoted(text), self._edit("texto", text, start, _encode_envelope_text)

    def _body(self, entry: _Box) -> None:
        """Valor de um cabeçalho ou de uma mensagem, com tabelas de referência só dele."""
        length_at = self._pos
        length = self._u32()
        self._payload = _Payload(length_at, self._pos, length)
        self.payloads.append(self._payload)
        end = self._pos + length
        self._objects0, self._strings, self._objects, self._traits = [], [], [], []
        try:
            self._value0(tr("valor"), entry, 0)
        except _Halt:
            self._payload.halted = True
            # O tamanho declarado é a única pista de onde o valor termina, e nem sempre vale:
            # pode ser 0xFFFFFFFF (desconhecido) e o BlazeDS escreve sempre 1.
            if not self._pos <= end <= len(self._data):
                raise
            self._pos = end
        finally:
            self._payload.end = self._pos

    # --- AMF0 ---

    def _value0(self, name: str | int, into: _Box, depth: int) -> None:
        marker = self._u8()
        if marker == 0x11:
            self._value3(name, into, depth)
        elif marker == 0x07:
            self._add(into, name, self._lookup(self._objects0, self._u16(), "objeto"))
        elif marker in _CONTAINERS0:
            self._container0(marker, name, into, depth)
        else:
            self._add(into, name, *self._scalar0(marker))

    def _scalar0(self, marker: int) -> tuple[str, _Edit | None]:
        start = self._pos  # logo depois do marcador
        if marker in _CONSTANTS0:
            return _CONSTANTS0[marker], None
        if marker == 0x00:
            shown = _number(self._double())
            return shown, self._edit(tr("número"), shown, start, _encode_double)
        if marker == 0x01:
            shown = _boolean(self._u8())
            return shown, self._edit("booleano", shown, start, _encode_boolean0)
        if marker == 0x02:
            text = self._text(self._u16())
            return _quoted(text), self._edit("texto", text, start - 1, _encode_string0)
        if marker in (0x0C, 0x0F):  # string longa e documento XML
            text = self._text(self._u32())
            encode = partial(_encode_long0, marker)
            return _quoted(text), self._edit(
                "texto" if marker == 0x0C else "xml", text, start - 1, encode
            )
        if marker == 0x0B:
            moment = self._date()
            self._take(2)  # fuso horário: reservado, não muda o instante e não é editado
            return moment
        raise self._unknown("AMF0", marker)

    def _container0(self, marker: int, name: str | int, into: _Box, depth: int) -> None:
        box = self._child(into, name, "{}" if marker in (0x03, 0x10) else "[]")
        self._objects0.append(box)
        depth = self._deeper(depth)
        if marker == 0x0A:
            for index in range(self._count(self._u32(), 1)):
                self._value0(index, box, depth)
            return
        if marker == 0x10:
            box.label = _short(self._text(self._u16()))
        if marker == 0x08:
            self._u32()  # contagem do array ECMA: só uma dica, quem encerra é o marcador de fim
        self._properties0(box, depth)

    def _properties0(self, box: _Box, depth: int) -> None:
        while True:
            key = self._text(self._u16())
            if self._data[self._pos : self._pos + 1] == b"\x09":
                self._pos += 1
                return
            self._value0(key, box, depth)

    # --- AMF3 ---

    def _value3(self, name: str | int, into: _Box, depth: int) -> None:
        marker = self._u8()
        if marker <= 0x06:
            self._add(into, name, *self._scalar3(marker))
        elif marker <= _LAST_MARKER3:
            self._complex3(marker, name, into, depth)
        else:
            raise self._unknown("AMF3", marker)

    def _scalar3(self, marker: int) -> tuple[str, _Edit | None]:
        start = self._pos  # logo depois do marcador
        if marker in (0x02, 0x03):  # false e true: o marcador é o valor
            shown = _CONSTANTS3[marker]
            return shown, self._edit("booleano", shown, start - 1, _encode_boolean3)
        if marker in _CONSTANTS3:
            return _CONSTANTS3[marker], None
        if marker == 0x04:
            number = self._u29()  # inteiro de 29 bits em complemento de dois
            shown = str(number - 0x20000000 if number & 0x10000000 else number)
            return shown, self._edit("inteiro", shown, start, _encode_integer3)
        if marker == 0x05:
            shown = _number(self._double())
            return shown, self._edit(tr("número"), shown, start, _encode_double)
        return self._string_leaf3()

    def _complex3(self, marker: int, name: str | int, into: _Box, depth: int) -> None:
        """Tipos que entram na tabela de objetos: uma referência ou um valor novo."""
        start = self._pos
        head = self._u29()
        if not head & 1:
            self._add(into, name, self._lookup(self._objects, head >> 1, "objeto"))
            return
        if marker in _LEAVES3:
            leaf, edit = self._leaf3(marker, head >> 1, start)
            self._objects.append(leaf)
            self._add(into, name, leaf, edit)
            return
        box = self._child(into, name, "{}" if marker in (0x0A, 0x11) else "[]")
        self._objects.append(box)
        depth = self._deeper(depth)
        if marker == 0x09:
            self._array3(box, head >> 1, depth)
        elif marker == 0x0A:
            self._object3(box, head >> 1, depth)
        elif marker == 0x11:
            self._dictionary3(box, head >> 1, depth)
        else:
            self._vector3(marker, box, head >> 1, depth)

    def _leaf3(self, marker: int, size: int, start: int) -> tuple[str, _Edit | None]:
        """Data, ByteArray e os dois XML; `start` é onde começa o tamanho."""
        if marker == 0x08:
            return self._date()
        if marker == 0x0C:
            return _bytes(self._take(size)), None
        text = self._text(size)
        return _quoted(text), self._edit("xml", text, start, _encode_vr)

    def _string3(self, named: bool = True) -> str:
        """String em linha ou referência à tabela; `named`: usada como classe, membro ou chave."""
        start = self._pos
        head = self._u29()
        if not head & 1:
            index = head >> 1
            text = self._lookup(self._strings, index, "string")
            self._payload.references.append((start, self._pos, index))
            if named:
                self._payload.named.add(index)
            return text
        text = self._text(head >> 1)
        if text:  # a string vazia nunca entra na tabela
            self._strings.append(text)
            self._payload.strings.append(start)
        return text

    def _string_leaf3(self) -> tuple[str, _Edit | None]:
        start = self._pos
        references = len(self._payload.references)
        text = self._string3(named=False)
        if text not in self._leaves:
            self._leaves[text] = _quoted(text)
        if len(self._payload.references) > references:  # editável só onde está a original
            return self._leaves[text], None
        return self._leaves[text], self._edit("texto", text, start, _encode_vr, self._payload)

    def _pairs3(self, box: _Box, depth: int) -> None:
        """Pares nome/valor até o nome vazio: parte associativa de array e membros dinâmicos."""
        while key := self._string3():
            self._value3(key, box, depth)

    def _array3(self, box: _Box, dense: int, depth: int) -> None:
        self._pairs3(box, depth)
        for index in range(self._count(dense, 1)):
            self._value3(index, box, depth)

    def _object3(self, box: _Box, flags: int, depth: int) -> None:
        traits = self._traits3(flags)
        box.label = _short(traits.class_name)
        if traits.externalizable:
            self._external(traits.class_name, box, depth)
            return
        for member in traits.members:
            self._value3(member, box, depth)
        if traits.dynamic:
            self._pairs3(box, depth)

    def _traits3(self, flags: int) -> _Traits:
        if not flags & 1:
            return self._lookup(self._traits, flags >> 1, "classe")
        class_name = self._string3()
        members = tuple(self._string3() for _ in range(self._count(flags >> 3, 1)))
        traits = _Traits(class_name, bool(flags & 2), bool(flags & 4), members)
        self._traits.append(traits)
        return traits

    def _external(self, class_name: str, box: _Box, depth: int) -> None:
        if class_name in _WRAPPERS:
            self._value3(_WRAPPERS[class_name], box, depth)
        elif class_name in _SMALL_MESSAGES:
            for layer in _SMALL_MESSAGES[class_name]:
                self._flagged(layer, box, depth)
        else:
            self._halt(box, tr("classe externalizável: o conteúdo tem formato próprio"))

    def _flagged(self, layer: tuple[tuple[str, ...], ...], box: _Box, depth: int) -> None:
        """Uma classe de mensagem compacta: bytes de flags (0x80 = vem outro) e os valores."""
        flags = [self._u8()]
        while flags[-1] & 0x80:
            flags.append(self._u8())
        for index, byte in enumerate(flags):
            names = layer[index] if index < len(layer) else ()
            for bit in range(7):
                if not byte >> bit & 1:
                    continue
                if bit >= len(names):
                    self._halt(box, tr("mensagem compacta com um campo desconhecido"))
                self._value3(names[bit], box, depth)

    def _vector3(self, marker: int, box: _Box, count: int, depth: int) -> None:
        self._u8()  # tamanho fixo ou não: não muda a exibição
        if marker == 0x10:
            box.label = _short(f"Vector.<{self._string3() or '*'}>")
            for index in range(self._count(count, 1)):
                self._value3(index, box, depth)
            return
        box.label = f"Vector.<{_NUMBER_VECTORS3[marker]}>"
        size = 8 if marker == 0x0F else 4
        for index in range(self._count(count, size)):
            self._add(box, index, *self._vector_item(marker, size))

    def _vector_item(self, marker: int, size: int) -> tuple[str, _Edit | None]:
        start = self._pos
        raw = self._take(size)
        if marker == 0x0F:
            shown = _number(struct.unpack(">d", raw)[0])
            return shown, self._edit(tr("número"), shown, start, _encode_double)
        shown = str(int.from_bytes(raw, signed=marker == 0x0D))
        return shown, self._edit("inteiro", shown, start, _VECTOR_INTEGERS[marker])

    def _dictionary3(self, box: _Box, count: int, depth: int) -> None:
        box.label = "Dictionary"
        self._u8()  # chaves fracas ou não: não muda a exibição
        for index in range(self._count(count, 2)):
            entry = self._child(box, index, "{}")
            self._value3(tr("chave"), entry, depth)
            self._value3(tr("valor"), entry, depth)

    def _date(self) -> tuple[str, _Edit | None]:
        """Data: double de milissegundos. Fora do alcance de datetime não é editável."""
        start = self._pos
        milliseconds = self._double()
        moment = _iso_date(milliseconds)
        if moment is None:
            return tr("data inválida ({number} ms)").format(number=_number(milliseconds)), None
        return moment, self._edit("data", moment, start, _encode_date)

    # --- montagem e leitura crua ---

    def _add(self, box: _Box, name: str | int, item: _Box | str, edit: _Edit | None = None) -> None:
        """Guarda o item, ou só conta: depois de MAX_NODES itens nenhum outro chega à árvore.

        Um valor editável guardado vira campo, se ninguém antes teve o mesmo caminho (nomes
        repetidos num objeto: só o primeiro é editável).
        """
        if self._room <= 0:
            box.left += 1
            return
        self._room -= 1
        box.items.append((f"[{name}]" if isinstance(name, int) else name, item))
        if edit is not None and (path := _join(box.path, name)) is not None:
            self.edits.setdefault(path, edit)

    def _child(self, into: _Box, name: str | int, brackets: str) -> _Box:
        """Contêiner novo, já no lugar dele (depois do limite de nós, só contado)."""
        box = _Box(brackets, path=_join(into.path, name)) if self._room > 0 else self._void
        self._add(into, name, box)
        return box

    def _edit(
        self,
        kind: str,
        value: str,
        start: int,
        encode: Callable[[str], bytes],
        strings: _Payload | None = None,
    ) -> _Edit | None:
        """Valor editável que vai de `start` até onde a leitura está; None depois do limite."""
        if self._room <= 0:  # não chega à árvore nem aos campos: nem vale montar
            return None
        return _Edit(kind, value, start, self._pos, encode, strings)

    def _halt(self, box: _Box, reason: str) -> NoReturn:
        self._add(box, "…", tr("{reason}; não pode ser exibido").format(reason=reason))
        raise _Halt

    def _deeper(self, depth: int) -> int:
        if depth >= MAX_DEPTH:
            raise ValueError(tr("AMF aninhado demais para exibir em árvore"))
        return depth + 1

    def _lookup[T](self, table: list[T], index: int, kind: str) -> T:
        if index >= len(table):
            raise ValueError(
                tr("AMF inválido: referência a {kind} {index}, que não existe").format(
                    kind=kind, index=index
                )
            )
        return table[index]

    def _count(self, count: int, size: int) -> int:
        """Recusa uma contagem que não cabe no resto do corpo (`size` bytes ou mais por item)."""
        if count * size > len(self._data) - self._pos:
            raise ValueError(
                tr("AMF truncado: {count} itens declarados não cabem no corpo").format(count=count)
            )
        return count

    def _unknown(self, encoding: str, marker: int) -> ValueError:
        return ValueError(
            tr("Marcador {encoding} desconhecido: 0x{marker:02X} na posição {valor}").format(
                encoding=encoding, marker=marker, valor=self._pos - 1
            )
        )

    def _take(self, size: int) -> bytes:
        end = self._pos + size
        if end > len(self._data):
            missing = end - len(self._data)
            raise ValueError(
                tr("AMF truncado: faltam {missing} bytes na posição {pos}").format(
                    missing=missing, pos=self._pos
                )
            )
        chunk = self._data[self._pos : end]
        self._pos = end
        return chunk

    def _text(self, size: int) -> str:
        start = self._pos
        chunk = self._take(size)
        try:
            return chunk.decode("utf-8")
        except UnicodeDecodeError:
            pass
        try:
            # Servidores Java (BlazeDS) escrevem cada metade de um par substituto como um
            # caractere de 3 bytes (CESU-8); metade solta continua sendo erro.
            halves = chunk.decode("utf-8", "surrogatepass")
            return halves.encode("utf-16", "surrogatepass").decode("utf-16")
        except UnicodeDecodeError:
            raise ValueError(
                tr("AMF inválido: texto fora de UTF-8 na posição {start}").format(start=start)
            ) from None

    def _u8(self) -> int:
        return self._take(1)[0]

    def _u16(self) -> int:
        return int.from_bytes(self._take(2))

    def _u32(self) -> int:
        return int.from_bytes(self._take(4))

    def _u29(self) -> int:
        """Inteiro de tamanho variável: 7 bits por byte nos três primeiros, 8 no quarto."""
        value = 0
        for _ in range(3):
            byte = self._u8()
            value = value << 7 | byte & 0x7F
            if not byte & 0x80:
                return value
        return value << 8 | self._u8()

    def _double(self) -> float:
        return struct.unpack(">d", self._take(8))[0]


def amf_tree(body: bytes) -> TreeNode:
    """Árvore de um pacote AMF (cabeçalhos e mensagens).

    Levanta ValueError se não for AMF válido.
    """
    return _tree("AMF", _Reader(body).packet())


# --- Edição ---


def _read(body: bytes) -> tuple[dict[str, _Edit], list[_Payload]]:
    """Os valores editáveis, por caminho, e os valores de cabeçalhos e mensagens."""
    reader = _Reader(body)
    reader.packet()
    edits = {path: edit for path, edit in reader.edits.items() if _editable(edit)}
    return edits, reader.payloads


def _editable(edit: _Edit) -> bool:
    """Uma string AMF3 também usada como nome, ou num valor não lido até o fim, fica de fora."""
    strings = edit.strings
    if strings is None:
        return True
    return not strings.halted and not (
        edit.value and bisect_left(strings.strings, edit.start) in strings.named
    )


def _chosen(edits: dict[str, _Edit], changes: Mapping[str, str]) -> list[_Change]:
    """As mudanças que trocam algum valor, depois de conferir os caminhos."""
    chosen: list[_Change] = []
    seen: set[str] = set()
    for path, text in changes.items():
        if path in seen:
            raise ValueError(tr("Campo AMF repetido nas mudanças: {path}").format(path=path))
        seen.add(path)
        if path not in edits:
            raise ValueError(tr("Campo AMF inexistente ou não editável: {path}").format(path=path))
        if text != edits[path].value:  # o mesmo texto não toca nos bytes
            chosen.append((path, edits[path], text))
    return chosen


def _replaced(path: str, edit: _Edit, text: str) -> _Splice:
    try:
        return edit.start, edit.end, edit.encode(text)
    except ValueError as error:
        raise ValueError(f"{path}: {error}") from None


def _renumbered(chosen: list[_Change]) -> list[_Splice]:
    """Referências a strings AMF3 cujo índice muda porque uma string ficou vazia ou deixou de ser.

    A string vazia nunca entra na tabela: cada uma dessas trocas desloca as strings seguintes.
    """
    flips: dict[_Payload, list[_Change]] = {}
    for change in chosen:
        _, edit, text = change
        if edit.strings is not None and bool(text) != bool(edit.value):
            flips.setdefault(edit.strings, []).append(change)
    splices: list[_Splice] = []
    for strings, flipped in flips.items():
        splices += _shifted(strings, flipped)
    return splices


def _shifted(strings: _Payload, flips: list[_Change]) -> list[_Splice]:
    """As referências renumeradas de uma tabela; recusa esvaziar uma string referenciada."""
    referenced = {index for _, _, index in strings.references}
    removed: list[int] = []  # índices que saem da tabela
    inserted: list[int] = []  # posições de strings que entram nela
    for path, edit, _ in flips:
        if not edit.value:
            inserted.append(edit.start)
            continue
        index = bisect_left(strings.strings, edit.start)
        if index in referenced:
            raise ValueError(
                tr(
                    "{path}: esta string se repete por referência em outro ponto do "
                    "pacote e o AMF3 não referencia string vazia; ela não pode ficar "
                    "vazia"
                ).format(path=path)
            )
        removed.append(index)
    removed.sort()
    inserted.sort()
    splices: list[_Splice] = []
    for start, end, index in strings.references:
        shift = bisect_left(inserted, strings.strings[index]) - bisect_left(removed, index)
        if shift:
            splices.append((start, end, _u29_bytes((index + shift) << 1)))
    return splices


def _lengths(payloads: list[_Payload], splices: list[_Splice]) -> list[_Splice]:
    """O tamanho declarado de cada cabeçalho e mensagem que mudou, se ele estava certo.

    0xFFFFFFFF (desconhecido) e tamanhos errados, como o 1 do BlazeDS, ficam como estão: quem lê
    o pacote já não podia confiar neles. `splices` vem em ordem.
    """
    starts = [start for start, _, _ in splices]
    growth = list(accumulate((len(new) - (end - start) for start, end, new in splices), initial=0))
    fixed: list[_Splice] = []
    for payload in payloads:
        if payload.declared != payload.end - payload.start:
            continue
        first, last = bisect_left(starts, payload.start), bisect_left(starts, payload.end)
        if delta := growth[last] - growth[first]:
            length = (payload.declared + delta).to_bytes(4)
            fixed.append((payload.length_at, payload.length_at + 4, length))
    return fixed


def _spliced(data: bytes, splices: list[_Splice]) -> bytes:
    parts: list[bytes] = []
    last = 0
    for start, end, new in sorted(splices):
        parts += (data[last:start], new)
        last = end
    parts.append(data[last:])
    return b"".join(parts)


def _shape(edits: dict[str, _Edit]) -> list[tuple[str, str]]:
    return [(path, edit.kind) for path, edit in edits.items()]


def _check(edits: dict[str, _Edit], edited: bytes, changed: set[str]) -> None:
    """O resultado precisa ter os mesmos campos, com os mesmos valores fora os trocados.

    Só falha num pacote que já não fechava: um tamanho declarado errado que a troca torna
    plausível muda onde a leitura de um externalizável ilegível retoma.
    """
    try:
        after, _ = _read(edited)
    except ValueError:
        after = {}
    kept = _shape(after) == _shape(edits) and all(
        after[path].value == edit.value for path, edit in edits.items() if path not in changed
    )
    if not kept:
        raise ValueError(
            tr("A mudança deixaria o pacote AMF com outra estrutura e não foi aplicada")
        )


def amf_fields(body: bytes) -> list[AmfField]:
    """Os valores escalares editáveis do pacote, na ordem do documento.

    Levanta ValueError se não for AMF válido, como amf_tree.
    """
    edits, _ = _read(body)
    return [AmfField(path, edit.kind, edit.value) for path, edit in edits.items()]


def amf_with_fields(body: bytes, changes: Mapping[str, str]) -> bytes:
    """O pacote com os valores trocados (caminho -> texto, como em AmfField.value).

    Só os bytes dos valores trocados mudam, além dos tamanhos de cabeçalho e mensagem e das
    referências a strings que a troca invalida. Levanta ValueError (sem efeito) se o corpo não
    for AMF ou se algum valor ou caminho for inválido.
    """
    edits, payloads = _read(body)
    chosen = _chosen(edits, changes)
    if not chosen:
        return body
    splices = [_replaced(path, edit, text) for path, edit, text in chosen]
    splices += _renumbered(chosen)
    splices.sort()
    edited = _spliced(body, splices + _lengths(payloads, splices))
    _check(edits, edited, {path for path, _, _ in chosen})
    return edited
