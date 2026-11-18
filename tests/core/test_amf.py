import random
import re
import struct
import sys
from collections.abc import Callable, Iterator, Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from alfandega.core import amf, body_tree
from alfandega.core.amf import AmfField, amf_fields, amf_tree, amf_with_fields
from alfandega.core.body_tree import TreeNode

ARRAY_COLLECTION = "flex.messaging.io.ArrayCollection"
EXTERNALIZABLE = "classe externalizável: o conteúdo tem formato próprio; não pode ser exibido"
INTERRUPTED = "leitura interrompida: não dá para saber onde a mensagem termina"
UNKNOWN_LENGTH = 0xFFFFFFFF


def _leaf(name: str, value: str) -> TreeNode:
    return TreeNode(name, value)


def _nodes(root: TreeNode) -> list[TreeNode]:
    """Todos os nós, sem recursão (há árvores de teste mais fundas que o limite do Python)."""
    found, pending = [], [root]
    while pending:
        node = pending.pop()
        found.append(node)
        pending.extend(node.children)
    return found


def _depth(root: TreeNode) -> int:
    depth, node = 1, root
    while node.children:
        depth, node = depth + 1, node.children[0]
    return depth


# --- Codificadores escritos a partir da especificação, só para montar as entradas ---


def _u16(number: int) -> bytes:
    return struct.pack(">H", number)


def _u32(number: int) -> bytes:
    return struct.pack(">I", number)


def _f64(number: float) -> bytes:
    return struct.pack(">d", number)


def _utf(text: str) -> bytes:
    data = text.encode()
    return _u16(len(data)) + data


def _packet(
    headers: list[bytes] | None = None, messages: list[bytes] | None = None, version: int = 3
) -> bytes:
    headers, messages = headers or [], messages or []
    counted = _u16(len(headers)) + b"".join(headers) + _u16(len(messages)) + b"".join(messages)
    return _u16(version) + counted


def _header(name: str, value: bytes, must: bool = False, length: int | None = None) -> bytes:
    size = len(value) if length is None else length
    return _utf(name) + bytes([must]) + _u32(size) + value


def _message(
    value: bytes, target: str = "null", response: str = "/1", length: int | None = None
) -> bytes:
    size = len(value) if length is None else length
    return _utf(target) + _utf(response) + _u32(size) + value


type Pairs = list[tuple[str, bytes]]

NULL0, UNDEFINED0, UNSUPPORTED0 = b"\x05", b"\x06", b"\x0d"


def _number0(number: float) -> bytes:
    return b"\x00" + _f64(number)


def _boolean0(flag: bool) -> bytes:
    return b"\x01" + bytes([flag])


def _string0(text: str) -> bytes:
    return b"\x02" + _utf(text)


def _properties0(pairs: Pairs) -> bytes:
    return b"".join(_utf(key) + value for key, value in pairs) + b"\x00\x00\x09"


def _object0(pairs: Pairs) -> bytes:
    return b"\x03" + _properties0(pairs)


def _reference0(index: int) -> bytes:
    return b"\x07" + _u16(index)


def _ecma0(pairs: Pairs, count: int | None = None) -> bytes:
    return b"\x08" + _u32(len(pairs) if count is None else count) + _properties0(pairs)


def _strict0(*items: bytes) -> bytes:
    return b"\x0a" + _u32(len(items)) + b"".join(items)


def _date0(milliseconds: float) -> bytes:
    return b"\x0b" + _f64(milliseconds) + b"\x00\x00"


def _long0(marker: int, text: str) -> bytes:
    """String longa (0x0C) e documento XML (0x0F): tamanho em 32 bits."""
    data = text.encode()
    return bytes([marker]) + _u32(len(data)) + data


def _typed0(class_name: str, pairs: Pairs) -> bytes:
    return b"\x10" + _utf(class_name) + _properties0(pairs)


def _amf3(value: bytes) -> bytes:
    return b"\x11" + value


UNDEFINED3, NULL3, FALSE3, TRUE3 = b"\x00", b"\x01", b"\x02", b"\x03"
ARRAY3, OBJECT3, XML_DOC3, DATE3, XML3, BYTES3 = 0x09, 0x0A, 0x07, 0x08, 0x0B, 0x0C


def _u29(number: int) -> bytes:
    if number < 0x80:
        return bytes([number])
    if number < 0x4000:
        return bytes([number >> 7 | 0x80, number & 0x7F])
    if number < 0x200000:
        return bytes([number >> 14 | 0x80, number >> 7 & 0x7F | 0x80, number & 0x7F])
    high = [number >> 22 | 0x80, number >> 15 & 0x7F | 0x80, number >> 8 & 0x7F | 0x80]
    return bytes([*high, number & 0xFF])


def _vr(text: str) -> bytes:
    """String em linha (UTF-8-vr), sem marcador: nome de classe, de membro ou chave."""
    data = text.encode()
    return _u29(len(data) << 1 | 1) + data


def _integer3(number: int) -> bytes:
    return b"\x04" + _u29(number & 0x1FFFFFFF)


def _double3(number: float) -> bytes:
    return b"\x05" + _f64(number)


def _string3(text: str) -> bytes:
    return b"\x06" + _vr(text)


def _string_ref3(index: int) -> bytes:
    return b"\x06" + _u29(index << 1)


def _sized3(marker: int, data: bytes) -> bytes:
    """XMLDocument, XML e ByteArray: tamanho e bytes."""
    return bytes([marker]) + _u29(len(data) << 1 | 1) + data


def _date3(milliseconds: float) -> bytes:
    return b"\x08\x01" + _f64(milliseconds)


def _array3(*dense: bytes, assoc: Pairs | None = None) -> bytes:
    named = b"".join(_vr(key) + value for key, value in assoc or [])
    return b"\x09" + _u29(len(dense) << 1 | 1) + named + b"\x01" + b"".join(dense)


def _object3(class_name: str, sealed: Pairs | None = None, dynamic: Pairs | None = None) -> bytes:
    """Objeto com a classe (traits) em linha; `dynamic` diferente de None liga o bit dinâmico."""
    sealed = sealed or []
    flags = len(sealed) << 4 | (0b1000 if dynamic is not None else 0) | 0b0011
    names = b"".join(_vr(key) for key, _ in sealed)
    data = b"\x0a" + _u29(flags) + _vr(class_name) + names + b"".join(v for _, v in sealed)
    if dynamic is not None:
        data += b"".join(_vr(key) + value for key, value in dynamic) + b"\x01"
    return data


def _traits_ref3(index: int, *payload: bytes) -> bytes:
    """Objeto de uma classe já enviada; o payload são os valores (e o que mais ela exigir)."""
    return b"\x0a" + _u29(index << 2 | 0b01) + b"".join(payload)


def _ref3(marker: int, index: int) -> bytes:
    return bytes([marker]) + _u29(index << 1)


def _external3(class_name: str, payload: bytes) -> bytes:
    return b"\x0a" + _u29(0b0111) + _vr(class_name) + payload


def _vector3(marker: int, count: int, payload: bytes, fixed: bool = False) -> bytes:
    return bytes([marker]) + _u29(count << 1 | 1) + bytes([fixed]) + payload


def _dictionary3(*entries: tuple[bytes, bytes], weak: bool = False) -> bytes:
    pairs = b"".join(key + value for key, value in entries)
    return b"\x11" + _u29(len(entries) << 1 | 1) + bytes([weak]) + pairs


# --- Pacotes de exemplo ---


def _value(encoded: bytes) -> TreeNode:
    """O nó "valor" de um pacote com uma só mensagem cujo corpo AMF0 é `encoded`."""
    tree = amf_tree(_packet(messages=[_message(encoded)]))
    return tree.children[2].children[0].children[2]


def _value3(encoded: bytes) -> TreeNode:
    return _value(_amf3(encoded))


def _values3(*encoded: bytes) -> list[str]:
    return [child.value for child in _value3(_array3(*encoded)).children]


def _remoting_request(operation: str = "buscarClientes", first: int = 10) -> bytes:
    """Como o Flex envia uma chamada: lista AMF0 com um RemotingMessage em AMF3."""
    headers = _object3(
        "", dynamic=[("DSEndpoint", _string3("my-amf")), ("DSId", _string3("6F7A-0001"))]
    )
    call = _object3(
        "flex.messaging.messages.RemotingMessage",
        sealed=[
            ("source", NULL3),
            ("operation", _string3(operation)),
            ("body", _array3(_integer3(first), _string3("ana"))),
            ("clientId", NULL3),
            ("destination", _string3("clienteService")),
            ("headers", headers),
            ("messageId", _string3("0B9C-0001")),
            ("timeToLive", _integer3(0)),
            ("timestamp", _integer3(0)),
        ],
    )
    return _packet(messages=[_message(_strict0(_amf3(call)), target="null", response="/2")])


def _remoting_response() -> bytes:
    """Como o BlazeDS responde: AcknowledgeMessage com referências e tamanho declarado 1.

    Tabela de strings: 0 a classe, 1 a 8 os membros, 9 ArrayCollection, 10 Cliente, 11 "id",
    12 "nome", 13 "criadoEm", 14 "Ana", 15 "Bia". Tabela de classes: 0 AcknowledgeMessage,
    1 anônima, 2 ArrayCollection, 3 Cliente. Tabela de objetos: 0 a mensagem, 1 os headers,
    2 a ArrayCollection, 3 a lista, 4 a primeira linha, 5 a data.
    """
    first = _object3(
        "com.acme.Cliente",
        sealed=[
            ("id", _integer3(1)),
            ("nome", _string3("Ana")),
            ("criadoEm", _date3(1_700_000_000_123.0)),
        ],
    )
    second = _traits_ref3(3, _integer3(2), _string3("Bia"), _ref3(DATE3, 5))
    third = _traits_ref3(3, _integer3(3), _string_ref3(14), NULL3)
    ack = _object3(
        "flex.messaging.messages.AcknowledgeMessage",
        sealed=[
            ("timestamp", _double3(1_700_000_000_123.0)),
            ("headers", _object3("", dynamic=[])),
            ("body", _external3(ARRAY_COLLECTION, _array3(first, second, third))),
            ("correlationId", _string3("0B9C-0001")),
            ("messageId", _string3("6F7A-0002")),
            ("timeToLive", _double3(0.0)),
            ("clientId", _string3("C1")),
            ("destination", NULL3),
        ],
    )
    return _packet(messages=[_message(_amf3(ack), target="/2/onResult", response="", length=1)])


def _every_amf0_type() -> bytes:
    value = _strict0(
        _number0(1.5),
        _boolean0(True),
        _string0("olá"),
        _object0([("a", NULL0), ("b", UNDEFINED0)]),
        _reference0(1),
        _ecma0([("k", UNSUPPORTED0)]),
        _date0(0.0),
        _long0(0x0C, "longa"),
        _long0(0x0F, "<a/>"),
        _typed0("com.acme.Ponto", [("x", _number0(1.0))]),
        _amf3(_integer3(7)),
    )
    header = _header("Credentials", _object0([("userid", _string0("ana"))]), must=True)
    return _packet(headers=[header], messages=[_message(value)], version=0)


def _every_amf3_type() -> bytes:
    cliente = _object3("com.acme.Cliente", sealed=[("id", _integer3(-1))], dynamic=[("x", TRUE3)])
    value = _array3(
        UNDEFINED3,
        NULL3,
        FALSE3,
        TRUE3,
        _integer3(300),
        _double3(1.5),
        _string3("olá"),
        _string_ref3(0),
        _sized3(XML_DOC3, b"<a/>"),
        _date3(0.0),
        cliente,
        _traits_ref3(0, _integer3(2), b"\x01"),
        _ref3(OBJECT3, 3),
        _sized3(XML3, b"<b/>"),
        _sized3(BYTES3, b"\x00\x01"),
        _vector3(0x0D, 1, struct.pack(">i", -2)),
        _vector3(0x0E, 1, struct.pack(">I", 2)),
        _vector3(0x0F, 1, _f64(1.5)),
        _vector3(0x10, 1, _vr("com.acme.Item") + NULL3),
        _dictionary3((_string3("k"), _integer3(1))),
        _external3(ARRAY_COLLECTION, _array3(TRUE3)),
        _external3("DSK", b"\x01" + NULL3 + b"\x00\x00"),
        assoc=[("chave", _integer3(1))],
    )
    return _packet(messages=[_message(_amf3(value))])


class DescribeAmfEnvelope:
    def test_shows_the_version_the_headers_and_the_messages(self) -> None:
        body = _packet(
            headers=[_header("Credentials", _object0([("userid", _string0("ana"))]), must=True)],
            messages=[_message(_strict0(_number0(1.5)), target="servico.soma", response="/1")],
            version=0,
        )
        header = TreeNode(
            "[0]",
            "{3}",
            (
                _leaf("nome", '"Credentials"'),
                _leaf("obrigatório", "true"),
                TreeNode("valor", "{1}", (_leaf("userid", '"ana"'),)),
            ),
        )
        message = TreeNode(
            "[0]",
            "{3}",
            (
                _leaf("alvo", '"servico.soma"'),
                _leaf("resposta", '"/1"'),
                TreeNode("valor", "[1]", (_leaf("[0]", "1.5"),)),
            ),
        )
        assert amf_tree(body) == TreeNode(
            "AMF",
            "{3}",
            (
                _leaf("versão", "0"),
                TreeNode("cabeçalhos", "[1]", (header,)),
                TreeNode("mensagens", "[1]", (message,)),
            ),
        )

    def test_shows_a_packet_without_headers_or_messages(self) -> None:
        assert amf_tree(_packet()) == TreeNode(
            "AMF",
            "{3}",
            (_leaf("versão", "3"), _leaf("cabeçalhos", "[0]"), _leaf("mensagens", "[0]")),
        )

    @pytest.mark.parametrize("version", [0, 1, 3])
    def test_accepts_the_versions_clients_send(self, version: int) -> None:
        assert amf_tree(_packet(version=version)).children[0] == _leaf("versão", str(version))

    @pytest.mark.parametrize("body", [_packet(version=2), _packet(version=4), b'{"a": 1}', b"<a/>"])
    def test_rejects_a_body_with_another_version(self, body: bytes) -> None:
        with pytest.raises(ValueError, match="versão"):
            amf_tree(body)

    def test_rejects_bytes_left_after_the_last_message(self) -> None:
        with pytest.raises(ValueError, match="sobram 2 bytes"):
            amf_tree(_packet(messages=[_message(NULL0)]) + b"\x05\x05")

    @pytest.mark.parametrize("length", [1, 0, 9999, UNKNOWN_LENGTH])
    def test_reads_values_whatever_their_declared_length(self, length: int) -> None:
        value = _strict0(_string0("a"), _number0(2.0))
        declared = _packet(
            headers=[_header("h", value, length=length)],
            messages=[_message(value, length=length)],
        )
        exact = _packet(headers=[_header("h", value)], messages=[_message(value)])
        assert amf_tree(declared) == amf_tree(exact)

    def test_starts_new_reference_tables_for_each_header_and_message(self) -> None:
        def value(text: str) -> bytes:
            return _strict0(_object0([]), _reference0(1), _amf3(_string3(text)), _amf3(b"\x06\x00"))

        tree = amf_tree(
            _packet(
                headers=[_header("h", value("um"))],
                messages=[_message(value("dois")), _message(value("três"))],
            )
        )
        found = [
            [child.value for child in entry.children[2].children]
            for section in tree.children[1:]
            for entry in section.children
        ]
        assert found == [
            ["{0}", "{0}", '"um"', '"um"'],
            ["{0}", "{0}", '"dois"', '"dois"'],
            ["{0}", "{0}", '"três"', '"três"'],
        ]

    @pytest.mark.parametrize(
        "second", [_reference0(0), _amf3(_string_ref3(0)), _amf3(_ref3(ARRAY3, 0))]
    )
    def test_rejects_a_reference_to_a_value_of_another_message(self, second: bytes) -> None:
        first = _strict0(_amf3(_array3(_string3("a"))))
        with pytest.raises(ValueError, match="referência"):
            amf_tree(_packet(messages=[_message(first), _message(second)]))

    def test_keeps_the_amf3_tables_between_the_values_of_one_message(self) -> None:
        value = _strict0(_amf3(_array3(_string3("a"))), _amf3(_string_ref3(0)), _amf3(b"\x09\x00"))
        assert [child.value for child in _value(value).children] == ["[1]", '"a"', "[1]"]


class DescribeAmf0Values:
    def test_tells_strings_from_numbers_booleans_and_the_empty_values(self) -> None:
        value = _strict0(
            _number0(1.5),
            _number0(-2.0),
            _number0(float("nan")),
            _boolean0(True),
            _boolean0(False),
            _string0('olá "x"'),
            _string0(""),
            NULL0,
            UNDEFINED0,
            UNSUPPORTED0,
        )
        assert [child.value for child in _value(value).children] == [
            "1.5",
            "-2.0",
            "NaN",
            "true",
            "false",
            '"olá \\"x\\""',
            '""',
            "null",
            "undefined",
            "unsupported",
        ]

    def test_shows_long_strings_and_xml_documents_as_strings(self) -> None:
        long = "ç" * 70_000  # não cabe no tamanho de 16 bits da string comum
        value = _strict0(_long0(0x0C, long), _long0(0x0F, "<a>1</a>"))
        assert [child.value for child in _value(value).children] == [f'"{long}"', '"<a>1</a>"']

    def test_shows_dates_in_iso_8601_utc_ignoring_the_time_zone_field(self) -> None:
        with_zone = b"\x0b" + _f64(1_700_000_000_123.0) + struct.pack(">h", -180)
        value = _strict0(_date0(0.0), with_zone, _date0(-1.0), _date0(1e20))
        assert [child.value for child in _value(value).children] == [
            "1970-01-01T00:00:00.000Z",
            "2023-11-14T22:13:20.123Z",
            "1969-12-31T23:59:59.999Z",
            "data inválida (1e+20 ms)",
        ]

    def test_summarises_objects_and_arrays_with_their_item_counts(self) -> None:
        value = _object0(
            [
                ("lista", _strict0(_number0(1.0), _strict0())),
                ("mapa", _ecma0([("a", NULL0), ("0", _string0("zero"))])),
                ("vazio", _object0([])),
            ]
        )
        assert _value(value) == TreeNode(
            "valor",
            "{3}",
            (
                TreeNode("lista", "[2]", (_leaf("[0]", "1.0"), _leaf("[1]", "[0]"))),
                TreeNode("mapa", "[2]", (_leaf("a", "null"), _leaf("0", '"zero"'))),
                _leaf("vazio", "{0}"),
            ),
        )

    def test_reads_an_ecma_array_to_its_end_marker_whatever_its_count(self) -> None:
        for count in (0, 1, 7):
            value = _ecma0([("a", NULL0), ("b", NULL0)], count=count)
            assert _value(value) == TreeNode(
                "valor", "[2]", (_leaf("a", "null"), _leaf("b", "null"))
            )

    def test_shows_the_class_name_of_a_typed_object(self) -> None:
        value = _typed0("com.acme.Ponto", [("x", _number0(1.0)), ("y", _number0(2.0))])
        assert _value(value) == TreeNode(
            "valor", "com.acme.Ponto {2}", (_leaf("x", "1.0"), _leaf("y", "2.0"))
        )

    def test_resolves_references_to_objects_and_arrays(self) -> None:
        value = _strict0(
            _object0([("a", _number0(1.0))]),
            _typed0("T", []),
            _ecma0([("k", NULL0)]),
            _strict0(_boolean0(True)),
            _reference0(1),
            _reference0(2),
            _reference0(3),
            _reference0(4),
        )
        children = _value(value).children
        assert [(child.value, child.children) for child in children[4:]] == [
            (child.value, child.children) for child in children[:4]
        ]
        assert [child.value for child in children[:4]] == ["{1}", "T {0}", "[1]", "[1]"]

    def test_leaves_dates_and_strings_out_of_the_reference_table(self) -> None:
        value = _strict0(_date0(0.0), _string0("a"), _object0([]), _reference0(1))
        assert _value(value).children[3] == _leaf("[3]", "{0}")

    def test_switches_to_amf3_for_a_single_value(self) -> None:
        value = _object0([("x", _amf3(_array3(_integer3(7)))), ("y", _number0(1.0))])
        assert _value(value) == TreeNode(
            "valor", "{2}", (TreeNode("x", "[1]", (_leaf("[0]", "7"),)), _leaf("y", "1.0"))
        )

    @pytest.mark.parametrize("marker", [0x04, 0x09, 0x0E, 0x12, 0xFF])
    def test_rejects_reserved_and_unknown_markers(self, marker: int) -> None:
        with pytest.raises(ValueError, match="Marcador AMF0 desconhecido: 0x"):
            _value(bytes([marker]) + bytes(16))


class DescribeAmf3Values:
    def test_shows_undefined_null_and_booleans_bare(self) -> None:
        assert _values3(UNDEFINED3, NULL3, FALSE3, TRUE3) == ["undefined", "null", "false", "true"]

    @pytest.mark.parametrize(
        ("encoded", "shown"),
        [
            (b"\x04\x00", "0"),
            (b"\x04\x7f", "127"),
            (b"\x04\x81\x00", "128"),
            (b"\x04\xff\x7f", "16383"),
            (b"\x04\x81\x80\x00", "16384"),
            (b"\x04\xff\xff\x7f", "2097151"),
            (b"\x04\x80\xc0\x80\x00", "2097152"),
            (b"\x04\xbf\xff\xff\xff", "268435455"),
            (b"\x04\xff\xff\xff\xff", "-1"),
            (b"\x04\xc0\x80\x80\x00", "-268435456"),
        ],
    )
    def test_reads_variable_length_integers_including_negative_ones(
        self, encoded: bytes, shown: str
    ) -> None:
        assert _value3(encoded) == _leaf("valor", shown)

    @pytest.mark.parametrize("number", [0, 127, 128, 16383, 16384, 2097151, 2097152, 268435455])
    def test_agrees_with_the_test_encoder_on_integers(self, number: int) -> None:
        assert _values3(_integer3(number), _integer3(-number)) == [str(number), str(-number)]

    def test_shows_doubles_with_their_fraction(self) -> None:
        numbers = [1.5, -0.0, 3e9, 1e300, float("nan"), float("inf"), float("-inf")]
        assert _values3(*map(_double3, numbers)) == [
            "1.5",
            "-0.0",
            "3000000000.0",
            "1e+300",
            "NaN",
            "Infinity",
            "-Infinity",
        ]

    def test_quotes_strings_and_resolves_string_references(self) -> None:
        shown = _values3(
            _string3('olá "x"'),
            _string3(""),  # a string vazia não ocupa lugar na tabela
            _string3("b"),
            _string_ref3(0),
            _string_ref3(1),
            _string3(""),
        )
        assert shown == ['"olá \\"x\\""', '""', '"b"', '"olá \\"x\\""', '"b"', '""']

    def test_shares_the_string_table_between_keys_class_names_and_values(self) -> None:
        value = _array3(
            _object3("com.acme.A", sealed=[("nome", _string_ref3(0))]),
            _string_ref3(1),
            assoc=[("chave", _string_ref3(0))],
        )
        assert _value3(value) == TreeNode(
            "valor",
            "[3]",
            (
                _leaf("chave", '"chave"'),
                TreeNode("[0]", "com.acme.A {1}", (_leaf("nome", '"chave"'),)),
                _leaf("[1]", '"com.acme.A"'),
            ),
        )

    def test_shows_both_kinds_of_xml_as_strings_outside_the_string_table(self) -> None:
        shown = _values3(
            _sized3(XML_DOC3, b"<a/>"),
            _sized3(XML3, "<b>ç</b>".encode()),
            _string3("s"),
            _string_ref3(0),
            _ref3(XML3, 1),
            _ref3(XML_DOC3, 2),
        )
        assert shown == ['"<a/>"', '"<b>ç</b>"', '"s"', '"s"', '"<a/>"', '"<b>ç</b>"']

    def test_shows_dates_in_iso_8601_utc(self) -> None:
        shown = _values3(
            _date3(0.0),
            _date3(1_700_000_000_123.0),
            _ref3(DATE3, 2),
            _date3(float("nan")),
            _date3(-1e20),
        )
        assert shown == [
            "1970-01-01T00:00:00.000Z",
            "2023-11-14T22:13:20.123Z",
            "2023-11-14T22:13:20.123Z",
            "data inválida (NaN ms)",
            "data inválida (-1e+20 ms)",
        ]

    def test_shows_the_associative_part_of_an_array_before_the_dense_one(self) -> None:
        value = _array3(_integer3(1), _array3(), assoc=[("k", TRUE3), ("outra", NULL3)])
        assert _value3(value) == TreeNode(
            "valor",
            "[4]",
            (_leaf("k", "true"), _leaf("outra", "null"), _leaf("[0]", "1"), _leaf("[1]", "[0]")),
        )

    def test_shows_sealed_then_dynamic_members_under_the_class_name(self) -> None:
        value = _object3(
            "com.acme.Cliente",
            sealed=[("id", _integer3(7)), ("nome", _string3("Ana"))],
            dynamic=[("extra", NULL3)],
        )
        assert _value3(value) == TreeNode(
            "valor",
            "com.acme.Cliente {3}",
            (_leaf("id", "7"), _leaf("nome", '"Ana"'), _leaf("extra", "null")),
        )

    def test_shows_an_anonymous_object_like_a_json_object(self) -> None:
        assert _value3(_object3("", dynamic=[("a", TRUE3)])) == TreeNode(
            "valor", "{1}", (_leaf("a", "true"),)
        )
        assert _value3(_object3("", dynamic=[])) == _leaf("valor", "{0}")
        assert _value3(_object3("com.acme.Vazio")) == _leaf("valor", "com.acme.Vazio {0}")

    def test_reuses_the_traits_of_a_class_sent_before(self) -> None:
        value = _array3(
            _object3("com.acme.A", sealed=[("x", _integer3(1)), ("y", _integer3(2))]),
            _object3("com.acme.B", dynamic=[("d", NULL3)]),
            _traits_ref3(0, _integer3(3), _integer3(4)),
            _traits_ref3(1, _vr("e"), TRUE3, b"\x01"),
            _traits_ref3(0, NULL3, NULL3),
        )
        assert _value3(value).children == (
            TreeNode("[0]", "com.acme.A {2}", (_leaf("x", "1"), _leaf("y", "2"))),
            TreeNode("[1]", "com.acme.B {1}", (_leaf("d", "null"),)),
            TreeNode("[2]", "com.acme.A {2}", (_leaf("x", "3"), _leaf("y", "4"))),
            TreeNode("[3]", "com.acme.B {1}", (_leaf("e", "true"),)),
            TreeNode("[4]", "com.acme.A {2}", (_leaf("x", "null"), _leaf("y", "null"))),
        )

    def test_rejects_a_reference_to_traits_never_sent(self) -> None:
        with pytest.raises(ValueError, match="referência a classe 1"):
            _value3(_array3(_object3("A"), _traits_ref3(1)))

    def test_resolves_object_references_to_the_referenced_value(self) -> None:
        value = _array3(
            _object3("com.acme.A", sealed=[("lista", _array3(_integer3(1)))]),
            _ref3(OBJECT3, 1),
            _ref3(ARRAY3, 2),
        )
        inner = (_leaf("[0]", "1"),)
        assert _value3(value).children == (
            TreeNode("[0]", "com.acme.A {1}", (TreeNode("lista", "[1]", inner),)),
            TreeNode("[1]", "com.acme.A {1}", (TreeNode("lista", "[1]", inner),)),
            TreeNode("[2]", "[1]", inner),
        )

    def test_shows_a_byte_array_as_its_length_and_a_short_hex_preview(self) -> None:
        shown = _values3(
            _sized3(BYTES3, b""),
            _sized3(BYTES3, b"\x00\xff\x10"),
            _sized3(BYTES3, bytes(range(16))),
            _sized3(BYTES3, bytes(range(200))),
            _ref3(BYTES3, 2),
        )
        first_sixteen = "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f"
        assert shown == [
            "0 bytes",
            "3 bytes: 00 ff 10",
            f"16 bytes: {first_sixteen}",
            f"200 bytes: {first_sixteen} …",
            "3 bytes: 00 ff 10",
        ]

    def test_shows_number_vectors_with_their_element_type(self) -> None:
        value = _array3(
            _vector3(0x0D, 3, struct.pack(">3i", 1, -2, 2**31 - 1), fixed=True),
            _vector3(0x0E, 2, struct.pack(">2I", 0, 2**32 - 1)),
            _vector3(0x0F, 2, _f64(1.5) + _f64(float("-inf"))),
            _vector3(0x0D, 0, b""),
            _ref3(0x0E, 2),
        )
        unsigned = (_leaf("[0]", "0"), _leaf("[1]", "4294967295"))
        assert _value3(value).children == (
            TreeNode(
                "[0]",
                "Vector.<int> [3]",
                (_leaf("[0]", "1"), _leaf("[1]", "-2"), _leaf("[2]", "2147483647")),
            ),
            TreeNode("[1]", "Vector.<uint> [2]", unsigned),
            TreeNode(
                "[2]", "Vector.<Number> [2]", (_leaf("[0]", "1.5"), _leaf("[1]", "-Infinity"))
            ),
            _leaf("[3]", "Vector.<int> [0]"),
            TreeNode("[4]", "Vector.<uint> [2]", unsigned),
        )

    def test_shows_object_vectors_with_their_type_name(self) -> None:
        value = _array3(
            _vector3(0x10, 2, _vr("com.acme.Item") + _object3("com.acme.Item") + NULL3),
            _vector3(0x10, 1, _vr("") + _string_ref3(0)),
        )
        assert _value3(value).children == (
            TreeNode(
                "[0]",
                "Vector.<com.acme.Item> [2]",
                (_leaf("[0]", "com.acme.Item {0}"), _leaf("[1]", "null")),
            ),
            TreeNode("[1]", "Vector.<*> [1]", (_leaf("[0]", '"com.acme.Item"'),)),
        )

    def test_shows_a_dictionary_as_entries_with_key_and_value(self) -> None:
        value = _dictionary3(
            (_string3("a"), _integer3(1)), (_object3("", dynamic=[]), _ref3(0x11, 0)), weak=True
        )
        assert _value3(value) == TreeNode(
            "valor",
            "Dictionary {2}",
            (
                TreeNode("[0]", "{2}", (_leaf("chave", '"a"'), _leaf("valor", "1"))),
                TreeNode(
                    "[1]",
                    "{2}",
                    (
                        _leaf("chave", "{0}"),
                        _leaf("valor", "referência circular a valor (2 níveis acima)"),
                    ),
                ),
            ),
        )

    @pytest.mark.parametrize("marker", [0x12, 0x40, 0xFF])
    def test_rejects_unknown_markers(self, marker: int) -> None:
        with pytest.raises(ValueError, match="Marcador AMF3 desconhecido: 0x"):
            _value3(bytes([marker]) + bytes(16))


class DescribeExternalizableObjects:
    @pytest.mark.parametrize(
        ("class_name", "wrapped"),
        [
            (ARRAY_COLLECTION, "source"),
            ("flex.messaging.io.ArrayList", "source"),
            ("flex.messaging.io.ObjectProxy", "object"),
        ],
    )
    def test_shows_the_value_wrapped_by_the_flex_collections(
        self, class_name: str, wrapped: str
    ) -> None:
        value = _external3(class_name, _array3(_integer3(1)))
        assert _value3(value) == TreeNode(
            "valor", f"{class_name} {{1}}", (TreeNode(wrapped, "[1]", (_leaf("[0]", "1"),)),)
        )

    def test_counts_the_wrapper_and_its_class_in_the_reference_tables(self) -> None:
        value = _array3(
            _external3(ARRAY_COLLECTION, _array3(TRUE3)),
            _traits_ref3(0, _array3(FALSE3)),
            _ref3(ARRAY3, 2),
            _ref3(OBJECT3, 1),
        )
        first = TreeNode("source", "[1]", (_leaf("[0]", "true"),))
        assert _value3(value).children == (
            TreeNode("[0]", f"{ARRAY_COLLECTION} {{1}}", (first,)),
            TreeNode(
                "[1]",
                f"{ARRAY_COLLECTION} {{1}}",
                (TreeNode("source", "[1]", (_leaf("[0]", "false"),)),),
            ),
            TreeNode("[2]", "[1]", first.children),
            TreeNode("[3]", f"{ARRAY_COLLECTION} {{1}}", (first,)),
        )

    def test_reads_the_flagged_fields_of_a_small_acknowledge_message(self) -> None:
        uuid = _sized3(BYTES3, bytes(range(16)))
        abstract = b"\xa1\x03" + _array3(TRUE3) + _double3(5.0) + uuid + uuid
        value = _external3("DSK", abstract + b"\x02" + uuid + b"\x00")
        shown = "16 bytes: 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f"
        assert _value3(value) == TreeNode(
            "valor",
            "DSK {5}",
            (
                TreeNode("body", "[1]", (_leaf("[0]", "true"),)),
                _leaf("timestamp", "5.0"),
                _leaf("clientIdBytes", shown),
                _leaf("messageIdBytes", shown),
                _leaf("correlationIdBytes", shown),
            ),
        )

    def test_reads_every_field_of_the_small_message_classes(self) -> None:
        seven = b"".join(_integer3(number) for number in range(7))
        abstract = b"\x7f" + seven
        asynchronous = b"\x01" + _string3("c")
        command = _external3("DSC", abstract + asynchronous + b"\x01" + _integer3(5))
        names = ["body", "clientId", "destination", "headers", "messageId", "timestamp"]
        fields = [(name, str(index)) for index, name in enumerate([*names, "timeToLive"])]
        assert [(child.name, child.value) for child in _value3(command).children] == [
            *fields,
            ("correlationId", '"c"'),
            ("operation", "5"),
        ]
        plain = _external3("DSA", abstract + asynchronous)
        assert _value3(_array3(plain, NULL3)).children[1] == _leaf("[1]", "null")
        assert _value3(plain).value == "DSA {8}"

    def test_stops_at_a_small_message_with_a_field_it_does_not_know(self) -> None:
        unknown = _leaf("…", "mensagem compacta com um campo desconhecido; não pode ser exibido")
        for flags in (b"\x00\x00\x01", b"\x00\x04", b"\x80\x04", b"\x80\x80\x01"):
            value = _external3("DSK", flags + NULL3)
            assert _value3(value) == TreeNode("valor", "DSK {1}", (unknown,))

    def test_stops_the_message_at_an_unknown_externalizable_class_without_raising(self) -> None:
        secret = _external3("com.acme.Segredo", b"\x01\x02\x03")
        value = _amf3(_array3(_integer3(1), secret, _integer3(2)))
        tree = amf_tree(_packet(messages=[_message(value, length=UNKNOWN_LENGTH)]))
        stopped = TreeNode(
            "valor",
            "[2]",
            (
                _leaf("[0]", "1"),
                TreeNode("[1]", "com.acme.Segredo {1}", (_leaf("…", EXTERNALIZABLE),)),
            ),
        )
        message = TreeNode(
            "[0]", "{3}", (_leaf("alvo", '"null"'), _leaf("resposta", '"/1"'), stopped)
        )
        assert tree == TreeNode(
            "AMF",
            "{4}",
            (
                _leaf("versão", "3"),
                _leaf("cabeçalhos", "[0]"),
                TreeNode("mensagens", "[1]", (message,)),
                _leaf("…", INTERRUPTED),
            ),
        )

    def test_goes_on_to_the_next_message_when_the_declared_length_says_where_it_is(self) -> None:
        secret = _amf3(_external3("com.acme.Segredo", b"\xff\xfe\xfd"))
        tree = amf_tree(
            _packet(
                headers=[_header("h", secret)],
                messages=[_message(secret), _message(_string0("depois"))],
            )
        )
        stopped = TreeNode("valor", "com.acme.Segredo {1}", (_leaf("…", EXTERNALIZABLE),))
        assert tree.value == "{3}"
        assert tree.children[1].children[0].children[2] == stopped
        assert [entry.children[2] for entry in tree.children[2].children] == [
            stopped,
            _leaf("valor", '"depois"'),
        ]

    @pytest.mark.parametrize("length", [1, 4, 10_000, UNKNOWN_LENGTH])
    def test_stops_the_packet_when_the_declared_length_cannot_be_right(self, length: int) -> None:
        secret = _amf3(_external3("com.acme.Segredo", b"\xff\xfe\xfd"))
        tree = amf_tree(
            _packet(messages=[_message(secret, length=length), _message(_string0("depois"))])
        )
        assert tree.children[2].value == "[1]"
        assert tree.children[3] == _leaf("…", INTERRUPTED)


class DescribeFlexRemoting:
    def test_shows_a_remoting_message_request(self) -> None:
        call = TreeNode(
            "[0]",
            "flex.messaging.messages.RemotingMessage {9}",
            (
                _leaf("source", "null"),
                _leaf("operation", '"buscarClientes"'),
                TreeNode("body", "[2]", (_leaf("[0]", "10"), _leaf("[1]", '"ana"'))),
                _leaf("clientId", "null"),
                _leaf("destination", '"clienteService"'),
                TreeNode(
                    "headers",
                    "{2}",
                    (_leaf("DSEndpoint", '"my-amf"'), _leaf("DSId", '"6F7A-0001"')),
                ),
                _leaf("messageId", '"0B9C-0001"'),
                _leaf("timeToLive", "0"),
                _leaf("timestamp", "0"),
            ),
        )
        message = TreeNode(
            "[0]",
            "{3}",
            (
                _leaf("alvo", '"null"'),
                _leaf("resposta", '"/2"'),
                TreeNode("valor", "[1]", (call,)),
            ),
        )
        assert amf_tree(_remoting_request()) == TreeNode(
            "AMF",
            "{3}",
            (
                _leaf("versão", "3"),
                _leaf("cabeçalhos", "[0]"),
                TreeNode("mensagens", "[1]", (message,)),
            ),
        )

    def test_shows_an_acknowledge_message_response(self) -> None:
        def row(index: int, number: str, name: str, created: str) -> TreeNode:
            members = (_leaf("id", number), _leaf("nome", name), _leaf("criadoEm", created))
            return TreeNode(f"[{index}]", "com.acme.Cliente {3}", members)

        moment = "2023-11-14T22:13:20.123Z"
        rows = (
            row(0, "1", '"Ana"', moment),
            row(1, "2", '"Bia"', moment),
            row(2, "3", '"Ana"', "null"),
        )
        ack = TreeNode(
            "valor",
            "flex.messaging.messages.AcknowledgeMessage {8}",
            (
                _leaf("timestamp", "1700000000123.0"),
                _leaf("headers", "{0}"),
                TreeNode("body", f"{ARRAY_COLLECTION} {{1}}", (TreeNode("source", "[3]", rows),)),
                _leaf("correlationId", '"0B9C-0001"'),
                _leaf("messageId", '"6F7A-0002"'),
                _leaf("timeToLive", "0.0"),
                _leaf("clientId", '"C1"'),
                _leaf("destination", "null"),
            ),
        )
        tree = amf_tree(_remoting_response())
        assert tree.children[2] == TreeNode(
            "mensagens",
            "[1]",
            (
                TreeNode(
                    "[0]", "{3}", (_leaf("alvo", '"/2/onResult"'), _leaf("resposta", '""'), ack)
                ),
            ),
        )


class DescribeReferenceCycles:
    def test_shows_an_amf3_object_that_holds_itself_as_a_leaf(self) -> None:
        value = _object3("com.acme.No", sealed=[("id", _integer3(1)), ("eu", _ref3(OBJECT3, 0))])
        assert _value3(value) == TreeNode(
            "valor",
            "com.acme.No {2}",
            (_leaf("id", "1"), _leaf("eu", "referência circular a valor (1 nível acima)")),
        )

    def test_shows_an_amf0_object_that_holds_itself_as_a_leaf(self) -> None:
        value = _object0([("filhos", _strict0(_reference0(0), _reference0(1)))])
        assert _value(value) == TreeNode(
            "valor",
            "{1}",
            (
                TreeNode(
                    "filhos",
                    "[2]",
                    (
                        _leaf("[0]", "referência circular a valor (2 níveis acima)"),
                        _leaf("[1]", "referência circular a filhos (1 nível acima)"),
                    ),
                ),
            ),
        )

    def test_expands_a_shared_object_again_until_it_meets_an_ancestor(self) -> None:
        b = _object3("B", sealed=[("outro", _ref3(OBJECT3, 1))])
        a = _object3("A", sealed=[("outro", b)])
        assert _value3(_array3(a, _ref3(OBJECT3, 2))).children == (
            TreeNode(
                "[0]",
                "A {1}",
                (
                    TreeNode(
                        "outro",
                        "B {1}",
                        (_leaf("outro", "referência circular a [0] (2 níveis acima)"),),
                    ),
                ),
            ),
            TreeNode(
                "[1]",
                "B {1}",
                (
                    TreeNode(
                        "outro",
                        "A {1}",
                        (_leaf("outro", "referência circular a [1] (2 níveis acima)"),),
                    ),
                ),
            ),
        )

    def test_follows_a_chain_of_references_deeper_than_the_recursion_limit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Cada lista guarda a anterior: lado a lado no pacote, uma dentro da outra na árvore.
        monkeypatch.setattr(body_tree, "MAX_NODES", 2_000_000)
        count = sys.getrecursionlimit() + 100
        links = [_array3(NULL3), *(_array3(_ref3(ARRAY3, index)) for index in range(1, count))]
        last = _value3(_array3(*links)).children[-1]
        assert _depth(last) == count + 1


class DescribeLimits:
    def test_caps_a_huge_packet_and_says_how_much_was_left_out(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(body_tree, "MAX_NODES", 12)
        numbers = _amf3(_array3(*(_integer3(number) for number in range(7))))
        tree = amf_tree(_packet(messages=[_message(numbers), _message(NULL0)]))
        cut = TreeNode(
            "valor",
            "[7]",
            (
                _leaf("[0]", "0"),
                _leaf("[1]", "1"),
                _leaf("[2]", "2"),
                _leaf("[3]", "3"),
                _leaf("… mais 3", ""),
            ),
        )
        first = TreeNode("[0]", "{3}", (_leaf("alvo", '"null"'), _leaf("resposta", '"/1"'), cut))
        assert tree.children[2] == TreeNode("mensagens", "[2]", (first, _leaf("… mais 1", "")))

    @pytest.mark.parametrize("limit", range(1, 40))
    def test_keeps_within_any_node_limit(self, limit: int, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(body_tree, "MAX_NODES", limit)
        for body in (_every_amf0_type(), _every_amf3_type(), _remoting_response()):
            nodes = _nodes(amf_tree(body))
            cut = [node for node in nodes if node.name.startswith("… mais")]
            assert len(nodes) - len(cut) <= limit

    def test_keeps_hundreds_of_thousands_of_items_within_the_node_limit(self) -> None:
        tree = amf_tree(_packet(messages=[_message(_amf3(_array3(*[NULL3] * 300_000)))]))
        items = tree.children[2].children[0].children[2]
        shown = len(items.children) - 1
        assert items.value == "[300000]"
        assert items.children[-1] == _leaf(f"… mais {300_000 - shown}", "")
        assert len(_nodes(tree)) == body_tree.MAX_NODES + 1

    def test_keeps_references_that_multiply_within_the_node_limit(self) -> None:
        # Dez referências à lista anterior, dez vezes seguidas: 10^10 nós se fosse tudo expandido.
        levels = [_array3(*[TRUE3] * 10)]
        levels += [_array3(*[_ref3(ARRAY3, index)] * 10) for index in range(1, 10)]
        nodes = _nodes(_value3(_array3(*levels)))
        assert body_tree.MAX_NODES // 2 < len(nodes) < body_tree.MAX_NODES + 100

    def test_shares_one_leaf_between_the_references_to_a_huge_string(self) -> None:
        huge = "x" * 1_000_000
        children = _value3(_array3(_string3(huge), *[_string_ref3(0)] * 5000)).children
        assert children[-1].value == f'"{huge}"'
        assert len({id(child.value) for child in children}) == 1

    def test_shortens_a_class_name_repeated_on_every_node(self) -> None:
        name = "c" * 60_000
        children = _value(_strict0(_typed0(name, []), *[_reference0(1)] * 50)).children
        assert {child.value for child in children} == {"c" * 200 + "… {0}"}
        loop = _value(_object0([(name, _object0([("eu", _reference0(1))]))]))
        assert loop.children[0].children[0].value == (
            "referência circular a " + "c" * 200 + "… (1 nível acima)"
        )

    @pytest.mark.parametrize(
        ("opening", "innermost"),
        [
            (b"\x0a\x00\x00\x00\x01", NULL0),  # lista AMF0 de um item
            (b"\x03\x00\x01a", NULL0 + b"\x00\x00\x09" * amf.MAX_DEPTH),  # objeto AMF0
            (b"\x09\x03\x01", NULL3),  # lista AMF3 de um item
            (b"\x0a\x0b\x01\x03a", NULL3 + b"\x01" * amf.MAX_DEPTH),  # objeto AMF3 dinâmico
            (_external3(ARRAY_COLLECTION, b""), NULL3),
            (_external3("DSK", b"\x01"), NULL3 + b"\x00\x00" * amf.MAX_DEPTH),
        ],
    )
    def test_decodes_nesting_up_to_the_depth_limit(self, opening: bytes, innermost: bytes) -> None:
        amf3 = innermost.startswith(NULL3)
        nested = opening * amf.MAX_DEPTH + innermost
        value = _value3(nested) if amf3 else _value(nested)
        assert _depth(value) == amf.MAX_DEPTH + 1
        for depth in (amf.MAX_DEPTH + 1, 200_000):
            deeper = opening * depth
            with pytest.raises(ValueError, match="aninhado demais"):
                _value3(deeper) if amf3 else _value(deeper)

    @pytest.mark.parametrize(
        "value",
        [
            b"\x02\xff\xffabc",  # string AMF0
            b"\x0c\xff\xff\xff\xffabc",  # string longa AMF0
            b"\x0f\xff\xff\xff\xff<a/>",  # documento XML AMF0
            b"\x0a\xff\xff\xff\xff" + NULL0,  # lista AMF0
            _amf3(b"\x06\xff\xff\xff\xffabc"),  # string
            _amf3(b"\x0b\xff\xff\xff\xff<a/>"),  # XML
            _amf3(b"\x0c\xff\xff\xff\xff\x00"),  # ByteArray
            _amf3(b"\x09\xff\xff\xff\xff\x01" + NULL3),  # lista: parte densa
            _amf3(b"\x0a\xff\xff\xff\xf3\x01" + NULL3),  # objeto: membros da classe
            _amf3(b"\x0d\xff\xff\xff\xff\x00" + bytes(64)),  # Vector.<int>
            _amf3(b"\x0e\x23\x00" + bytes(60)),  # Vector.<uint>: 17 itens em 60 bytes
            _amf3(b"\x0f\x13\x00" + bytes(60)),  # Vector.<Number>: 9 itens em 60 bytes
            _amf3(b"\x10\xff\xff\xff\xff\x00\x01" + NULL3),  # Vector.<*>
            _amf3(b"\x11\xff\xff\xff\xff\x00" + NULL3 * 2),  # Dictionary
        ],
    )
    def test_rejects_a_declared_size_larger_than_what_is_left(self, value: bytes) -> None:
        with pytest.raises(ValueError, match="AMF truncado"):
            _value(value)


class DescribeMalformedInput:
    @pytest.mark.parametrize(
        "packet", [_every_amf0_type, _every_amf3_type, _remoting_request, _remoting_response]
    )
    def test_rejects_a_packet_cut_at_any_byte(self, packet: Callable[[], bytes]) -> None:
        body = packet()
        assert isinstance(amf_tree(body), TreeNode)
        for size in range(len(body)):
            with pytest.raises(ValueError, match="AMF"):
                amf_tree(body[:size])

    def test_gives_a_shorter_tree_or_an_error_when_cut_after_an_unknown_externalizable(
        self,
    ) -> None:
        secret = _amf3(_array3(_string3("a"), _external3("com.acme.Segredo", b"\x01\x02\x03")))
        body = _packet(
            headers=[_header("h", secret)],
            messages=[_message(secret, length=UNKNOWN_LENGTH), _message(_string0("depois"))],
        )
        whole = len(_nodes(amf_tree(body)))
        outcomes = set()
        for size in range(len(body)):
            try:
                outcomes.add(len(_nodes(amf_tree(body[:size]))) <= whole)
            except ValueError:
                outcomes.add(None)
        assert outcomes == {True, None}

    @pytest.mark.parametrize(
        "value",
        [
            _string0("a")[:-1] + b"\xff",
            _long0(0x0C, "a")[:-1] + b"\xff",
            _object0([("a", NULL0)]).replace(b"a", b"\xc3"),
            _typed0("a", []).replace(b"a", b"\xe9"),
            _amf3(b"\x06\x05\xed\xa0\x80"),  # meio par substituto em UTF-8 não é texto válido
            _amf3(_sized3(XML3, b"<a>\xff</a>")),
            _amf3(_array3(assoc=[("a", NULL3)]).replace(b"a", b"\x80")),
            _amf3(_object3("a").replace(b"a", b"\xff")),
        ],
    )
    def test_rejects_text_that_is_not_utf8(self, value: bytes) -> None:
        with pytest.raises(ValueError, match="UTF-8"):
            _value(value)

    def test_reads_characters_a_java_server_writes_as_two_surrogates(self) -> None:
        cesu8 = b"\xed\xa0\xbd\xed\xb8\x80"  # U+1F600 como par substituto, 3 bytes cada metade
        value = _strict0(b"\x02" + _u16(6) + cesu8, _amf3(b"\x06" + _u29(6 << 1 | 1) + cesu8))
        assert [child.value for child in _value(value).children] == ['"😀"', '"😀"']

    def test_rejects_a_header_or_target_name_that_is_not_utf8(self) -> None:
        for body in (
            _packet(headers=[_header("a", NULL0)]).replace(b"a", b"\xff"),
            _packet(messages=[_message(NULL0, target="a")]).replace(b"a", b"\xff"),
        ):
            with pytest.raises(ValueError, match="UTF-8"):
                amf_tree(body)

    @pytest.mark.parametrize(
        "value",
        [
            _reference0(0),
            _strict0(_reference0(1)),
            _amf3(_string_ref3(0)),
            _amf3(_array3(_string3(""), _string_ref3(0))),
            _amf3(_ref3(OBJECT3, 0)),
            _amf3(_array3(_ref3(DATE3, 1))),
            _amf3(_traits_ref3(0)),
        ],
    )
    def test_rejects_a_reference_to_something_never_sent(self, value: bytes) -> None:
        with pytest.raises(ValueError, match="referência"):
            _value(value)

    @pytest.mark.parametrize("body", [b"", b"\x00", b"\x00\x03", b"\x00\x03\x00\x00\x00"])
    def test_rejects_a_body_too_short_to_be_a_packet(self, body: bytes) -> None:
        with pytest.raises(ValueError, match="AMF truncado"):
            amf_tree(body)

    @pytest.mark.parametrize(
        "packet", [_every_amf0_type, _every_amf3_type, _remoting_request, _remoting_response]
    )
    def test_never_fails_with_anything_but_a_value_error(self, packet: Callable[[], bytes]) -> None:
        body = packet()
        chance = random.Random(len(body))
        for _ in range(3000):
            damaged = bytearray(body)
            for _ in range(chance.randint(1, 3)):
                damaged[chance.randrange(len(damaged))] = chance.randrange(256)
            try:
                tree = amf_tree(bytes(damaged))
            except ValueError as error:
                assert str(error)
            else:
                assert tree.name == "AMF"

    def test_survives_random_bytes_after_a_valid_start(self) -> None:
        chance = random.Random(7)
        start = _packet()[:-2] + _u16(1) + _utf("null") + _utf("/1") + _u32(UNKNOWN_LENGTH)
        for _ in range(3000):
            noise = bytes(chance.choices(range(0x14), k=chance.randint(0, 60)))
            for value in (noise, b"\x11" + noise, b"\x11\x0a" + noise, b"\x11\x09" + noise):
                try:
                    assert amf_tree(start + value).name == "AMF"
                except ValueError as error:
                    assert str(error)


# --- Edição: pacotes e ajudantes ---

VALUE = "mensagens[0].valor"
ROWS = "mensagens[0].valor.body.source"
REFERENCED = "não pode ficar vazia"  # string repetida por referência: recusa esperada


def _single(value: bytes) -> bytes:
    """Pacote com uma só mensagem cujo corpo AMF0 é `value`."""
    return _packet(messages=[_message(value)])


def _edited(value: bytes, path: str, text: str) -> bytes:
    """O pacote de `_single(value)` com `valor{path}` trocado por `text`."""
    return amf_with_fields(_single(value), {VALUE + path: text})


def _relative(body: bytes) -> list[tuple[str, str, str]]:
    """Campos dentro do valor da primeira mensagem: caminho a partir de "valor", tipo e valor."""
    fields = amf_fields(body)
    return [
        (f.path.removeprefix(VALUE), f.kind, f.value) for f in fields if f.path.startswith(VALUE)
    ]


def _value_fields(value: bytes) -> list[tuple[str, str, str]]:
    return _relative(_single(value))


def _iso(milliseconds: int) -> str:
    moment = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=milliseconds)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _secret() -> bytes:
    """Valor com um externalizável ilegível depois de um inteiro e de uma string."""
    hidden = _external3("com.acme.Segredo", b"\xff\xfe\xfd")
    return _amf3(_array3(_integer3(1), _string3("a"), hidden))


def _halted_with_length() -> bytes:
    """Com o tamanho certo a leitura pula o externalizável e segue para a próxima mensagem."""
    return _packet(
        headers=[_header("h", _secret())],
        messages=[_message(_secret()), _message(_string0("depois"))],
    )


def _halted_without_length() -> bytes:
    """Sem tamanho a leitura para no externalizável: o resto do pacote fica sem ler."""
    after = _message(_string0("depois"))
    return _packet(messages=[_message(_secret(), length=UNKNOWN_LENGTH), after])


def _member_ref3(class_name: str, member: int, value: bytes) -> bytes:
    """Objeto com um membro cujo nome é a referência `member` à tabela de strings."""
    return b"\x0a" + _u29(0b10011) + _vr(class_name) + _u29(member << 1) + value


def _string_table(first: str) -> bytes:
    """Strings em linha (a primeira pode ser vazia) e referências a elas como valor e como nome.

    Tabela de strings sem `first` vazia: 0 "a", 1 a classe T, 2 "n", 3 a classe U; com ela,
    tudo um índice depois.
    """
    shift = 1 if first else 0
    return _array3(
        _string3(first),
        _string3("a"),
        _object3("com.acme.T", sealed=[("n", _string_ref3(shift))]),
        _traits_ref3(0, _string_ref3(1 + shift)),
        _member_ref3("com.acme.U", 2 + shift, TRUE3),
        _string_ref3(shift),
    )


def _string_table_packet() -> bytes:
    return _single(_amf3(_string_table("")))


PACKETS = [
    _every_amf0_type,
    _every_amf3_type,
    _remoting_request,
    _remoting_response,
    _halted_with_length,
    _halted_without_length,
    _string_table_packet,
]


def _random_value(chance: random.Random, kind: str) -> str:
    """Um valor novo do tipo, já escrito como amf_fields o mostraria."""
    if kind == "booleano":
        return chance.choice(["true", "false"])
    if kind == "inteiro":
        return str(chance.randint(0, 2**28 - 1))  # cabe no U29 e nos vetores de int e uint
    if kind == "número":
        return chance.choice([repr(chance.uniform(-1e9, 1e9)), "NaN", "-Infinity", "-0.0"])
    if kind == "data":
        return _iso(chance.randint(-(10**12), 10**13))
    return chance.choice(["", "x", "olá 😀", 'com "aspas"', "a" * chance.randint(1, 300)])


def _respelled(field: AmfField) -> str:
    """Outra grafia do mesmo valor (com espaços, data com +00:00); texto não tem outra."""
    if field.kind in ("texto", "xml"):
        return field.value
    if field.kind == "data":
        return field.value.replace("Z", "+00:00")
    return f" {field.value} "


class _Twice(Mapping[str, str]):
    """Mapping que entrega a mesma chave duas vezes, como um multidict."""

    def __init__(self, path: str) -> None:
        self._path = path

    def __getitem__(self, key: str) -> str:
        return "2"

    def __iter__(self) -> Iterator[str]:
        return iter([self._path, self._path])

    def __len__(self) -> int:
        return 2


class DescribeAmfFields:
    def test_lists_the_scalar_values_of_a_response_once_with_readable_paths(self) -> None:
        # A data da segunda linha e o nome da terceira são referências: só o original é campo.
        assert amf_fields(_remoting_response()) == [
            AmfField("mensagens[0].alvo", "texto", "/2/onResult"),
            AmfField("mensagens[0].resposta", "texto", ""),
            AmfField(f"{VALUE}.timestamp", "número", "1700000000123.0"),
            AmfField(f"{ROWS}[0].id", "inteiro", "1"),
            AmfField(f"{ROWS}[0].nome", "texto", "Ana"),
            AmfField(f"{ROWS}[0].criadoEm", "data", "2023-11-14T22:13:20.123Z"),
            AmfField(f"{ROWS}[1].id", "inteiro", "2"),
            AmfField(f"{ROWS}[1].nome", "texto", "Bia"),
            AmfField(f"{ROWS}[2].id", "inteiro", "3"),
            AmfField(f"{VALUE}.correlationId", "texto", "0B9C-0001"),
            AmfField(f"{VALUE}.messageId", "texto", "6F7A-0002"),
            AmfField(f"{VALUE}.timeToLive", "número", "0.0"),
            AmfField(f"{VALUE}.clientId", "texto", "C1"),
        ]

    def test_lists_the_editable_amf0_values_with_the_envelope_names(self) -> None:
        fields = [(f.path, f.kind, f.value) for f in amf_fields(_every_amf0_type())]
        assert fields == [
            ("cabeçalhos[0].nome", "texto", "Credentials"),
            ("cabeçalhos[0].obrigatório", "booleano", "true"),
            ("cabeçalhos[0].valor.userid", "texto", "ana"),
            ("mensagens[0].alvo", "texto", "null"),
            ("mensagens[0].resposta", "texto", "/1"),
            (f"{VALUE}[0]", "número", "1.5"),
            (f"{VALUE}[1]", "booleano", "true"),
            (f"{VALUE}[2]", "texto", "olá"),
            (f"{VALUE}[6]", "data", "1970-01-01T00:00:00.000Z"),
            (f"{VALUE}[7]", "texto", "longa"),
            (f"{VALUE}[8]", "xml", "<a/>"),
            (f"{VALUE}[9].x", "número", "1.0"),
            (f"{VALUE}[10]", "inteiro", "7"),
        ]

    def test_lists_the_editable_amf3_values_and_skips_the_others(self) -> None:
        # Fora: undefined, null, a referência a "chave", ByteArray, a referência a objeto.
        assert _relative(_every_amf3_type()) == [
            (".chave", "inteiro", "1"),
            ("[2]", "booleano", "false"),
            ("[3]", "booleano", "true"),
            ("[4]", "inteiro", "300"),
            ("[5]", "número", "1.5"),
            ("[6]", "texto", "olá"),
            ("[8]", "xml", "<a/>"),
            ("[9]", "data", "1970-01-01T00:00:00.000Z"),
            ("[10].id", "inteiro", "-1"),
            ("[10].x", "booleano", "true"),
            ("[11].id", "inteiro", "2"),
            ("[13]", "xml", "<b/>"),
            ("[15][0]", "inteiro", "-2"),
            ("[16][0]", "inteiro", "2"),
            ("[17][0]", "número", "1.5"),
            ("[19][0].chave", "texto", "k"),
            ("[19][0].valor", "inteiro", "1"),
            ("[20].source[0]", "booleano", "true"),
        ]

    def test_lists_a_value_reached_by_reference_only_where_it_first_appears(self) -> None:
        amf0 = _strict0(_object0([("a", _number0(1.0))]), _reference0(1))
        assert _value_fields(amf0) == [("[0].a", "número", "1.0")]
        amf3 = _array3(
            _object3("A", sealed=[("n", _integer3(1)), ("eu", _ref3(OBJECT3, 1))]),
            _ref3(OBJECT3, 1),
            _sized3(XML3, b"<x/>"),
            _ref3(XML3, 2),
            _date3(0.0),
            _ref3(DATE3, 3),
            _string3("s"),
            _string_ref3(3),
        )
        assert _value_fields(_amf3(amf3)) == [
            ("[0].n", "inteiro", "1"),
            ("[2]", "xml", "<x/>"),
            ("[4]", "data", "1970-01-01T00:00:00.000Z"),
            ("[6]", "texto", "s"),
        ]

    def test_leaves_out_strings_that_are_also_class_member_or_key_names(self) -> None:
        named_class = b"\x0a" + _u29(0b1011) + _u29(1 << 1) + b"\x01"
        key = b"\x09\x01" + _u29(2 << 1) + NULL3 + b"\x01"
        value = _array3(
            _string3("nome"),
            _string3("Classe"),
            _string3("chave"),
            _string3("livre"),
            _member_ref3("com.acme.T", 0, _integer3(5)),
            named_class,
            key,
        )
        assert _value_fields(_amf3(value)) == [
            ("[3]", "texto", "livre"),
            ("[4].nome", "inteiro", "5"),
        ]

    def test_quotes_names_that_are_not_one_word_and_keeps_the_first_of_a_repeated_name(
        self,
    ) -> None:
        names = ["a.b", "", "[0]", "dois nomes", 'x"y', "olá_1", "a", "a"]
        value = _object0([(name, _number0(index)) for index, name in enumerate(names)])
        assert [path for path, _, _ in _value_fields(value)] == [
            '["a.b"]',
            '[""]',
            '["[0]"]',
            '["dois nomes"]',
            '["x\\"y"]',
            ".olá_1",
            ".a",
        ]
        assert _value_fields(value)[-1] == (".a", "número", "6.0")

    def test_leaves_out_values_whose_path_would_be_too_long(self) -> None:
        long = "k" * 2000
        value = _object0([(long, _object0([("n", _number0(1.0))])), ("n", _number0(2.0))])
        assert _value_fields(value) == [(".n", "número", "2.0")]

    def test_leaves_out_dates_that_cannot_be_shown(self) -> None:
        value = _strict0(_date0(1e20), _amf3(_date3(float("nan"))), _date0(0.0))
        assert _value_fields(value) == [("[2]", "data", "1970-01-01T00:00:00.000Z")]

    def test_leaves_out_what_an_unreadable_externalizable_may_reference(self) -> None:
        # A string antes do externalizável pode ser referenciada por bytes que não foram lidos.
        assert [(f.path, f.value) for f in amf_fields(_halted_with_length())] == [
            ("cabeçalhos[0].nome", "h"),
            ("cabeçalhos[0].obrigatório", "false"),
            ("cabeçalhos[0].valor[0]", "1"),
            ("mensagens[0].alvo", "null"),
            ("mensagens[0].resposta", "/1"),
            ("mensagens[0].valor[0]", "1"),
            ("mensagens[1].alvo", "null"),
            ("mensagens[1].resposta", "/1"),
            ("mensagens[1].valor", "depois"),
        ]
        assert [f.path for f in amf_fields(_halted_without_length())] == [
            "mensagens[0].alvo",
            "mensagens[0].resposta",
            "mensagens[0].valor[0]",
        ]

    @pytest.mark.parametrize("limit", range(1, 40))
    def test_keeps_within_any_node_limit(self, limit: int, monkeypatch: pytest.MonkeyPatch) -> None:
        whole = {packet: amf_fields(packet()) for packet in PACKETS}
        monkeypatch.setattr(body_tree, "MAX_NODES", limit)
        for packet in PACKETS:
            capped = amf_fields(packet())
            assert len(capped) <= limit
            assert capped == whole[packet][: len(capped)]

    def test_keeps_hundreds_of_thousands_of_values_within_the_node_limit(self) -> None:
        body = _single(_amf3(_array3(*[_integer3(7)] * 300_000)))
        assert len(amf_fields(body)) < body_tree.MAX_NODES

    @pytest.mark.parametrize(
        "body",
        [
            b"",
            b'{"a": 1}',
            _remoting_request()[:-1],
            _single(b"\x0a\x00\x00\x00\x01" * (amf.MAX_DEPTH + 1)),
            _single(_amf3(_string_ref3(0))),
            _packet(messages=[_message(NULL0)]) + b"\x05",
        ],
    )
    def test_rejects_what_amf_tree_rejects_with_the_same_message(self, body: bytes) -> None:
        with pytest.raises(ValueError) as tree_error:
            amf_tree(body)
        for read in (amf_fields, lambda body: amf_with_fields(body, {})):
            with pytest.raises(ValueError) as error:
                read(body)
            assert str(error.value) == str(tree_error.value)

    @pytest.mark.parametrize("packet", PACKETS)
    def test_never_fails_with_anything_but_a_value_error(self, packet: Callable[[], bytes]) -> None:
        body = packet()
        chance = random.Random(len(body))
        for _ in range(1500):
            damaged = bytearray(body)
            for _ in range(chance.randint(1, 3)):
                damaged[chance.randrange(len(damaged))] = chance.randrange(256)
            try:
                assert isinstance(amf_fields(bytes(damaged)), list)
            except ValueError as error:
                assert str(error)


class DescribeAmfWithFields:
    @pytest.mark.parametrize("packet", PACKETS)
    def test_gives_back_the_same_bytes_without_changes(self, packet: Callable[[], bytes]) -> None:
        body = packet()
        assert amf_with_fields(body, {}) == body
        assert amf_with_fields(body, {f.path: f.value for f in amf_fields(body)}) == body

    @pytest.mark.parametrize("packet", PACKETS)
    def test_encodes_another_spelling_of_each_value_to_the_same_bytes(
        self, packet: Callable[[], bytes]
    ) -> None:
        body = packet()
        assert amf_with_fields(body, {f.path: _respelled(f) for f in amf_fields(body)}) == body

    def test_rewrites_only_the_changed_values_and_the_message_length(self) -> None:
        changes = {f"{VALUE}[0].operation": "salvar", f"{VALUE}[0].body[0]": "300000"}
        edited = amf_with_fields(_remoting_request(), changes)
        assert edited == _remoting_request("salvar", 300_000)

    def test_fixes_the_declared_length_of_headers_and_messages(self) -> None:
        def body(header: str, message: str) -> bytes:
            return _packet(
                headers=[_header("h", _strict0(_string0(header)))],
                messages=[_message(_strict0(_string0(message))), _message(_string0("fim"))],
            )

        changes = {"cabeçalhos[0].valor[0]": "", f"{VALUE}[0]": "uma bem maior"}
        assert amf_with_fields(body("abc", "x"), changes) == body("", "uma bem maior")

    @pytest.mark.parametrize("length", [1, 0, 9999, UNKNOWN_LENGTH])
    def test_keeps_a_declared_length_that_was_already_wrong(self, length: int) -> None:
        def body(text: str) -> bytes:
            value = _strict0(_string0(text))
            return _packet(
                headers=[_header("h", value, length=length)],
                messages=[_message(value, length=length)],
            )

        changes = {"cabeçalhos[0].valor[0]": "abc", f"{VALUE}[0]": "abc"}
        assert amf_with_fields(body("a"), changes) == body("abc")

    def test_fixes_the_length_that_skips_an_unreadable_externalizable(self) -> None:
        def body(number: int, text: str) -> bytes:
            hidden = _external3("com.acme.Segredo", b"\xff\xfe\xfd")
            secret = _amf3(_array3(_integer3(number), _string3("a"), hidden))
            return _packet(messages=[_message(secret), _message(_string0(text))])

        changes = {f"{VALUE}[0]": "300000", "mensagens[1].valor": "depois!"}
        edited = amf_with_fields(body(1, "depois"), changes)
        assert edited == body(300_000, "depois!")
        assert amf_fields(edited)[-1] == AmfField("mensagens[1].valor", "texto", "depois!")

    def test_refuses_a_change_that_would_move_where_reading_resumes(self) -> None:
        # O tamanho declarado passa do fim por um byte: inútil, a leitura para no externalizável.
        # Um byte a mais no valor o tornaria plausível e a mensagem seguinte sumiria dentro dele.
        secret = _strict0(_string0("a"), _amf3(_external3("com.acme.Segredo", b"\xff\xfe")))
        after = _message(_string0("depois"))
        body = _packet(messages=[_message(secret, length=len(secret) + len(after) + 1), after])
        with pytest.raises(ValueError, match="outra estrutura"):
            amf_with_fields(body, {f"{VALUE}[0]": "ab"})
        assert amf_with_fields(body, {f"{VALUE}[0]": "b"}) == body.replace(b"\x01a", b"\x01b")

    @pytest.mark.parametrize(
        "path",
        [
            f"{ROWS}[1].criadoEm",  # data alcançada por referência
            f"{ROWS}[2].nome",  # string alcançada por referência
            f"{ROWS}[2].criadoEm",  # null
            f"{VALUE}.destination",  # null
            f"{VALUE}.headers",  # contêiner
            f"{VALUE}.body",  # externalizável
            "mensagens[1].alvo",
            "versão",
            f"{VALUE}.timestamp ",
        ],
    )
    def test_rejects_a_path_that_is_not_an_editable_field(self, path: str) -> None:
        with pytest.raises(ValueError, match=f"inexistente ou não editável: {re.escape(path)}$"):
            amf_with_fields(_remoting_response(), {path: "1"})

    def test_rejects_a_path_given_twice(self) -> None:
        with pytest.raises(ValueError, match=re.escape(f"repetido nas mudanças: {VALUE}[0]")):
            amf_with_fields(_single(_strict0(_number0(1.0))), _Twice(f"{VALUE}[0]"))

    def test_applies_nothing_when_any_change_is_invalid(self) -> None:
        body = _single(_strict0(_number0(1.0), _number0(2.0)))
        with pytest.raises(ValueError, match=re.escape(f'{VALUE}[1]: "dois" não é um número')):
            amf_with_fields(body, {f"{VALUE}[0]": "5", f"{VALUE}[1]": "dois"})
        with pytest.raises(ValueError, match="inexistente"):
            amf_with_fields(body, {f"{VALUE}[0]": "5", f"{VALUE}[2]": "6"})
        assert amf_fields(body)[-2:] == [
            AmfField(f"{VALUE}[0]", "número", "1.0"),
            AmfField(f"{VALUE}[1]", "número", "2.0"),
        ]


class DescribeAmfEditedValues:
    @pytest.mark.parametrize(
        ("text", "number"),
        [
            ("1", 1.0),
            ("-2.5", -2.5),
            ("1e3", 1000.0),
            ("1E-3", 0.001),
            (".5", 0.5),
            ("5.", 5.0),
            ("+7", 7.0),
            (" 8 ", 8.0),
            ("-0.0", -0.0),
            ("NaN", float("nan")),
            ("Infinity", float("inf")),
            ("-Infinity", float("-inf")),
        ],
    )
    def test_accepts_the_number_formats_people_type(self, text: str, number: float) -> None:
        assert _edited(_number0(1.5), "", text) == _single(_number0(number))
        assert _edited(_amf3(_double3(1.5)), "", text) == _single(_amf3(_double3(number)))
        vector = _amf3(_vector3(0x0F, 1, _f64(1.5)))
        assert _edited(vector, "[0]", text) == _single(_amf3(_vector3(0x0F, 1, _f64(number))))

    @pytest.mark.parametrize(
        "text", ["", "abc", "1,5", "0x10", "nan", "inf", "1.2.3", "--1", "1e", "٣", "1e999"]
    )
    def test_rejects_what_is_not_a_number(self, text: str) -> None:
        with pytest.raises(ValueError, match=r"não é um número|não cabe num número de 64 bits"):
            _edited(_number0(1.5), "", text)

    @pytest.mark.parametrize(
        ("text", "number"),
        [("-268435456", -(2**28)), ("-1", -1), (" +0 ", 0), ("128", 128), ("268435455", 2**28 - 1)],
    )
    def test_keeps_an_amf3_integer_an_integer_within_29_bits(self, text: str, number: int) -> None:
        assert _edited(_amf3(_integer3(1)), "", text) == _single(_amf3(_integer3(number)))

    @pytest.mark.parametrize("text", ["268435456", "-268435457", "4294967296", "9" * 5000])
    def test_refuses_an_amf3_integer_outside_29_bits_with_the_range(self, text: str) -> None:
        with pytest.raises(ValueError, match=r"fora do intervalo .*\(-268435456 a 268435455\)"):
            _edited(_amf3(_integer3(1)), "", text)

    @pytest.mark.parametrize("text", ["1.0", "1e3", "abc", "", "0x1", "NaN"])
    def test_refuses_to_turn_an_integer_into_another_type(self, text: str) -> None:
        with pytest.raises(ValueError, match="não é um inteiro"):
            _edited(_amf3(_integer3(1)), "", text)

    def test_uses_the_range_of_int_and_uint_vectors(self) -> None:
        def ints(*numbers: int) -> bytes:
            return _amf3(_vector3(0x0D, len(numbers), struct.pack(f">{len(numbers)}i", *numbers)))

        def uints(*numbers: int) -> bytes:
            return _amf3(_vector3(0x0E, len(numbers), struct.pack(f">{len(numbers)}I", *numbers)))

        assert _edited(ints(0), "[0]", "-2147483648") == _single(ints(-(2**31)))
        assert _edited(uints(0), "[0]", "4294967295") == _single(uints(2**32 - 1))
        with pytest.raises(ValueError, match=r"\(-2147483648 a 2147483647\)"):
            _edited(ints(0), "[0]", "2147483648")
        with pytest.raises(ValueError, match=r"\(0 a 4294967295\)"):
            _edited(uints(0), "[0]", "-1")

    def test_writes_booleans_as_an_amf0_byte_or_an_amf3_marker(self) -> None:
        assert _edited(_boolean0(True), "", "false") == _single(_boolean0(False))
        assert _edited(_amf3(TRUE3), "", " false ") == _single(_amf3(FALSE3))
        assert _edited(_amf3(FALSE3), "", "true") == _single(_amf3(TRUE3))
        header = _packet(headers=[_header("h", NULL0, must=True)])
        changes = {"cabeçalhos[0].obrigatório": "false"}
        assert amf_with_fields(header, changes) == _packet(headers=[_header("h", NULL0)])

    @pytest.mark.parametrize("text", ["sim", "1", "True", "", "verdadeiro"])
    def test_rejects_anything_but_true_and_false(self, text: str) -> None:
        with pytest.raises(ValueError, match="não é true nem false"):
            _edited(_boolean0(True), "", text)

    def test_writes_dates_in_utc_keeping_the_amf0_time_zone_field(self) -> None:
        zone = struct.pack(">h", -180)
        moment = "2023-11-14T22:13:20.123Z"
        edited = _edited(b"\x0b" + _f64(0.0) + zone, "", moment)
        assert edited == _single(b"\x0b" + _f64(1_700_000_000_123.0) + zone)
        offset = "2023-11-14T19:13:20.123-03:00"
        assert _edited(_amf3(_date3(0.0)), "", offset) == _single(
            _amf3(_date3(1_700_000_000_123.0))
        )
        assert _value_fields(_amf3(_date3(1_700_000_000_123.0))) == [("", "data", moment)]

    @pytest.mark.parametrize(
        "text", ["2023-11-14T22:13:20", "2023-11-14", "ontem", "", "0001-01-01T00:00:00+01:00"]
    )
    def test_rejects_dates_without_time_zone_or_out_of_range(self, text: str) -> None:
        with pytest.raises(ValueError, match="não é uma data ISO 8601 com fuso"):
            _edited(_date0(0.0), "", text)

    def test_switches_an_amf0_string_to_a_long_string_past_65535_bytes(self) -> None:
        fits, past = "x" * 65_535, "ç" * 32_768  # 65 536 bytes em UTF-8
        assert _edited(_string0("a"), "", fits) == _single(_string0(fits))
        assert _edited(_string0("a"), "", past) == _single(_long0(0x0C, past))
        assert _value_fields(_long0(0x0C, past)) == [("", "texto", past)]
        assert _edited(_long0(0x0C, past), "", "curta") == _single(_long0(0x0C, "curta"))

    def test_refuses_an_envelope_name_past_65535_bytes(self) -> None:
        fits = "x" * 65_535
        edited = amf_with_fields(_single(NULL0), {"mensagens[0].alvo": fits})
        assert edited == _packet(messages=[_message(NULL0, target=fits)])
        for path in ("mensagens[0].resposta", "cabeçalhos[0].nome"):
            body = _packet(headers=[_header("h", NULL0)], messages=[_message(NULL0)])
            with pytest.raises(ValueError, match=f"{re.escape(path)}: .*no máximo 65535"):
                amf_with_fields(body, {path: fits + "x"})

    def test_writes_amf3_strings_in_utf8_with_the_length_they_need(self) -> None:
        for text in ("", "olá 😀", "x" * 64, "y" * 20_000):
            assert _edited(_amf3(_string3("a")), "", text) == _single(_amf3(_string3(text)))

    def test_refuses_an_amf3_string_longer_than_its_length_field(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(amf, "_MAX_U28", 3)  # o de verdade são 256 MiB
        assert _edited(_amf3(_string3("a")), "", "abc") == _single(_amf3(_string3("abc")))
        with pytest.raises(ValueError, match="no máximo 3"):
            _edited(_amf3(_string3("a")), "", "abcd")

    def test_edits_xml_as_text(self) -> None:
        new = "<b>ç</b>"
        assert _edited(_long0(0x0F, "<a/>"), "", new) == _single(_long0(0x0F, new))
        for marker in (XML_DOC3, XML3):
            before, after = _sized3(marker, b"<a/>"), _sized3(marker, new.encode())
            assert _edited(_amf3(before), "", new) == _single(_amf3(after))

    def test_writes_utf8_and_rejects_a_lone_surrogate(self) -> None:
        for value in (_string0("a"), _amf3(_string3("a")), _amf3(_sized3(XML3, b"a"))):
            with pytest.raises(ValueError, match="metade solta de par substituto"):
                _edited(value, "", "\ud800")
        with pytest.raises(ValueError, match="par substituto"):
            amf_with_fields(_single(NULL0), {"mensagens[0].alvo": "\udfff"})

    def test_reads_a_java_surrogate_pair_but_writes_standard_utf8(self) -> None:
        cesu8 = b"\x02" + _u16(6) + b"\xed\xa0\xbd\xed\xb8\x80"  # 😀 como o BlazeDS escreve
        value = _strict0(cesu8, _number0(1.0))
        assert _edited(value, "[0]", "😀") == _single(value)
        assert _edited(value, "[1]", "2") == _single(_strict0(cesu8, _number0(2.0)))
        assert _edited(value, "[0]", "😀!") == _single(_strict0(_string0("😀!"), _number0(1.0)))


class DescribeAmfStringTableEdits:
    def test_renumbers_the_references_after_an_empty_string_that_gets_text(self) -> None:
        assert _edited(_amf3(_string_table("")), "[0]", "x") == _single(_amf3(_string_table("x")))

    def test_renumbers_the_references_after_a_string_that_becomes_empty(self) -> None:
        assert _edited(_amf3(_string_table("x")), "[0]", "") == _single(_amf3(_string_table("")))

    def test_widens_a_reference_whose_new_index_needs_another_byte(self) -> None:
        strings = [_string3(f"s{index}") for index in range(64)]
        before = _array3(_string3(""), *strings, _string_ref3(63))
        after = _array3(_string3("x"), *strings, _string_ref3(64))
        assert len(_string_ref3(64)) == len(_string_ref3(63)) + 1
        assert _edited(_amf3(before), "[0]", "x") == _single(_amf3(after))
        assert _edited(_amf3(after), "[0]", "") == _single(_amf3(before))

    def test_combines_strings_that_gain_and_lose_text_in_one_edit(self) -> None:
        def value(first: str, third: str, refs: tuple[int, int]) -> bytes:
            texts = (_string3(first), _string3("a"), _string3(third), _string3("b"))
            return _amf3(_array3(*texts, *map(_string_ref3, refs)))

        changes = {f"{VALUE}[2]": "", f"{VALUE}[0]": "x"}
        edited = amf_with_fields(_single(value("", "c", (0, 2))), changes)
        assert edited == _single(value("x", "", (1, 2)))

    def test_refuses_to_empty_a_string_that_is_repeated_by_reference(self) -> None:
        with pytest.raises(ValueError, match=re.escape(f"{VALUE}[1]: ") + f".*{REFERENCED}"):
            _edited(_amf3(_string_table("")), "[1]", "")

    def test_changes_every_reference_to_an_edited_string(self) -> None:
        edited = amf_with_fields(_remoting_response(), {f"{ROWS}[0].nome": "Carla"})
        rows = amf_tree(edited).children[2].children[0].children[2].children[2].children[0]
        assert [row.children[1].value for row in rows.children] == ['"Carla"', '"Bia"', '"Carla"']


class DescribeAmfEditFuzzing:
    @pytest.mark.parametrize("packet", PACKETS)
    def test_keeps_every_other_field_after_random_edits(self, packet: Callable[[], bytes]) -> None:
        body = packet()
        before = amf_fields(body)
        chance = random.Random(len(body))
        for _ in range(300):
            picked = chance.sample(before, chance.randint(1, min(4, len(before))))
            changes = {f.path: _random_value(chance, f.kind) for f in picked}
            try:
                edited = amf_with_fields(body, changes)
            except ValueError as error:
                assert REFERENCED in str(error)
                continue
            assert amf_tree(edited).name == "AMF"
            expected = [replace(f, value=changes.get(f.path, f.value)) for f in before]
            assert amf_fields(edited) == expected

    @pytest.mark.parametrize("packet", PACKETS)
    def test_restores_the_original_bytes_with_the_inverse_edit(
        self, packet: Callable[[], bytes]
    ) -> None:
        body = packet()
        before = amf_fields(body)
        chance = random.Random(len(body))
        for _ in range(300):
            picked = chance.sample(before, chance.randint(1, min(4, len(before))))
            try:
                edited = amf_with_fields(
                    body, {f.path: _random_value(chance, f.kind) for f in picked}
                )
            except ValueError as error:
                assert REFERENCED in str(error)
                continue
            assert amf_with_fields(edited, {f.path: f.value for f in picked}) == body

    @pytest.mark.parametrize("packet", PACKETS)
    def test_keeps_the_same_guarantees_on_damaged_packets(
        self, packet: Callable[[], bytes]
    ) -> None:
        body = packet()
        chance = random.Random(len(body))
        for _ in range(1500):
            damaged = bytearray(body)
            for _ in range(chance.randint(1, 3)):
                damaged[chance.randrange(len(damaged))] = chance.randrange(256)
            try:
                before = amf_fields(bytes(damaged))
            except ValueError:
                continue
            if not before:
                continue
            picked = chance.choice(before)
            changes = {picked.path: _random_value(chance, picked.kind)}
            try:
                edited = amf_with_fields(bytes(damaged), changes)
            except ValueError as error:
                assert str(error)
                continue
            expected = [replace(f, value=changes.get(f.path, f.value)) for f in before]
            assert amf_fields(edited) == expected
