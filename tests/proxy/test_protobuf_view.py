from pathlib import Path

import pytest
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from google.protobuf.internal.encoder import _VarintBytes  # type: ignore[attr-defined]

from alfandega.proxy.protobuf_view import content_type_parameters, encode, render


def _descriptor_set() -> descriptor_pb2.FileDescriptorSet:
    file = descriptor_pb2.FileDescriptorProto(name="loja.proto", package="loja", syntax="proto3")
    message = file.message_type.add(name="Pedido")
    message.field.add(name="id", number=1, type=3, label=1)  # int64
    message.field.add(name="cliente", number=2, type=9, label=1)  # string
    message.field.add(name="itens", number=3, type=9, label=3)  # repeated string
    return descriptor_pb2.FileDescriptorSet(file=[file])


@pytest.fixture
def descriptor(tmp_path: Path) -> str:
    path = tmp_path / "loja.desc"
    path.write_bytes(_descriptor_set().SerializeToString())
    return str(path)


def _encoded(**fields: object) -> bytes:
    pool = descriptor_pool.DescriptorPool()
    pool.Add(_descriptor_set().file[0])
    message_class = message_factory.GetMessageClass(pool.FindMessageTypeByName("loja.Pedido"))
    return message_class(**fields).SerializeToString()


class DescribeRender:
    def test_shows_fields_by_name(self, descriptor: str) -> None:
        body = _encoded(id=42, cliente="Ana", itens=["café", "pão"])
        assert render(body, (descriptor,), "loja.Pedido", delimited=False) == (
            'id: 42\ncliente: "Ana"\nitens: "café"\nitens: "pão"\n'
        )

    def test_shows_each_message_of_a_delimited_list(self, descriptor: str) -> None:
        first, second = _encoded(id=1), _encoded(id=2)
        body = _VarintBytes(len(first)) + first + _VarintBytes(len(second)) + second
        assert render(body, (descriptor,), "loja.Pedido", delimited=True) == "id: 1\n\n---\nid: 2\n"

    def test_accepts_the_same_descriptor_listed_twice(self, descriptor: str) -> None:
        assert render(_encoded(id=7), (descriptor, descriptor), "loja.Pedido", False) == "id: 7\n"

    @pytest.mark.parametrize(
        ("body", "message_type", "match"),
        [
            (b"\x08\x01", "", "Informe o tipo"),
            (b"\x08\x01", "loja.Inexistente", "não está em nenhum descritor"),
            (b"\xff\xff\xff", "loja.Pedido", "não é um loja.Pedido válido"),
        ],
    )
    def test_explains_what_is_missing(
        self, descriptor: str, body: bytes, message_type: str, match: str
    ) -> None:
        with pytest.raises(ValueError, match=match):
            render(body, (descriptor,), message_type, delimited=False)

    def test_reports_an_unreadable_descriptor(self, tmp_path: Path) -> None:
        (tmp_path / "lixo.desc").write_bytes(b"\xff\xff nao e um descritor")
        for path in (tmp_path / "lixo.desc", tmp_path / "sumiu.desc"):
            with pytest.raises(ValueError, match="descritores"):
                render(b"", (str(path),), "loja.Pedido", delimited=False)


def test_reads_the_content_type_parameters_charles_uses() -> None:
    parameters = content_type_parameters(
        'application/x-protobuf; messageType="loja.Pedido"; delimited=true; desc=file:///a.desc'
    )
    assert parameters == {
        "messagetype": "loja.Pedido",
        "delimited": "true",
        "desc": "file:///a.desc",
    }
    assert content_type_parameters("application/json") == {}


class DescribeEncode:
    def test_is_the_inverse_of_render(self, descriptor: str) -> None:
        body = _encoded(id=42, cliente="Ana", itens=["café"])
        text = render(body, (descriptor,), "loja.Pedido", delimited=False)
        assert encode(text, (descriptor,), "loja.Pedido", delimited=False) == body

    def test_encodes_an_edited_value(self, descriptor: str) -> None:
        text = 'id: 7\ncliente: "Bia"\n'
        assert encode(text, (descriptor,), "loja.Pedido", delimited=False) == _encoded(
            id=7, cliente="Bia"
        )

    def test_keeps_a_delimited_list_delimited(self, descriptor: str) -> None:
        first, second = _encoded(id=1), _encoded(id=2)
        body = _VarintBytes(len(first)) + first + _VarintBytes(len(second)) + second
        text = render(body, (descriptor,), "loja.Pedido", delimited=True)
        assert encode(text, (descriptor,), "loja.Pedido", delimited=True) == body

    @pytest.mark.parametrize("text", ["id: dois", "campo_inexistente: 1", "id: 1\n---\nid: x"])
    def test_explains_invalid_text(self, descriptor: str, text: str) -> None:
        with pytest.raises(ValueError, match="Texto Protobuf inválido"):
            encode(text, (descriptor,), "loja.Pedido", delimited="---" in text)
