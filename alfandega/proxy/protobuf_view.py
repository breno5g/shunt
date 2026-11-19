"""Protocol Buffers com descritores: mostra os campos pelo nome, como o Charles.

Sem descritor o mitmproxy já mostra os campos por número; aqui entram os arquivos
.desc (FileDescriptorSet, gerados com `protoc --descriptor_set_out`).
"""

from __future__ import annotations

from email.message import Message
from functools import lru_cache
from pathlib import Path

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory, text_format
from google.protobuf.internal.decoder import _DecodeVarint32  # type: ignore[attr-defined]
from google.protobuf.internal.encoder import _VarintBytes  # type: ignore[attr-defined]
from google.protobuf.message import DecodeError
from google.protobuf.message import Message as ProtobufMessage

from ..i18n import tr

VIEW_NAME = "protobuf (com descritor)"
MAX_DESCRIPTOR_BYTES = 20_000_000


def content_type_parameters(content_type: str) -> dict[str, str]:
    """Parâmetros do Content-Type que o Charles usa: messageType, desc, delimited."""
    parsed = Message()
    parsed["content-type"] = content_type
    return {key.lower(): str(value) for key, value in parsed.get_params([])[1:]}


@lru_cache(maxsize=16)
def _pool(descriptor_files: tuple[tuple[str, float], ...]) -> descriptor_pool.DescriptorPool:
    pool = descriptor_pool.DescriptorPool()
    for name, _modified in descriptor_files:
        path = Path(name)
        if path.stat().st_size > MAX_DESCRIPTOR_BYTES:
            raise ValueError(tr("Descritor grande demais: {name}").format(name=path.name))
        descriptor_set = descriptor_pb2.FileDescriptorSet.FromString(path.read_bytes())
        for file in descriptor_set.file:
            try:
                pool.Add(file)
            except TypeError:
                continue  # o mesmo arquivo .proto veio em dois descritores
    return pool


def _message_class(descriptors: tuple[str, ...], message_type: str) -> type[ProtobufMessage]:
    try:
        files = tuple(
            (str(path), path.stat().st_mtime)
            for path in (Path(name).expanduser() for name in descriptors)
        )
        pool = _pool(files)
        return message_factory.GetMessageClass(pool.FindMessageTypeByName(message_type))
    except KeyError:
        raise ValueError(
            tr("O tipo {message_type!r} não está em nenhum descritor configurado.").format(
                message_type=message_type
            )
        ) from None
    except (OSError, DecodeError) as error:
        raise ValueError(
            tr("Não consegui ler os descritores Protobuf: {error}").format(error=error)
        ) from error


def _split_delimited(body: bytes) -> list[bytes]:
    messages, position = [], 0
    while position < len(body):
        size, position = _DecodeVarint32(body, position)
        messages.append(body[position : position + size])
        position += size
    return messages


MESSAGE_SEPARATOR = "\n---\n"


def _require_type(message_type: str) -> None:
    if not message_type:
        raise ValueError(
            tr(
                "Informe o tipo da mensagem: no Content-Type (messageType=pacote.Tipo) ou em "
                "Configurações › Protobuf."
            )
        )


def render(body: bytes, descriptors: tuple[str, ...], message_type: str, delimited: bool) -> str:
    """Texto legível da mensagem. Levanta ValueError se não der para decodificar."""
    _require_type(message_type)
    message_class = _message_class(descriptors, message_type)
    try:
        parts = _split_delimited(body) if delimited else [body]
        decoded = [message_class.FromString(part) for part in parts]
    except (DecodeError, IndexError) as error:
        raise ValueError(
            tr("O corpo não é um {message_type} válido: {error}").format(
                message_type=message_type, error=error
            )
        ) from error
    return MESSAGE_SEPARATOR.join(
        text_format.MessageToString(message, as_utf8=True) for message in decoded
    )


def encode(text: str, descriptors: tuple[str, ...], message_type: str, delimited: bool) -> bytes:
    """O inverso de `render`: texto editado → corpo binário. ValueError se o texto for inválido."""
    _require_type(message_type)
    message_class = _message_class(descriptors, message_type)
    parts = text.split(MESSAGE_SEPARATOR) if delimited else [text]
    encoded = []
    for number, part in enumerate(parts, start=1):
        message = message_class()
        try:
            text_format.Parse(part, message)
        except text_format.ParseError as error:
            where = f" (mensagem {number})" if delimited else ""
            raise ValueError(
                tr("Texto Protobuf inválido{where}: {error}").format(where=where, error=error)
            ) from error
        serialized = message.SerializeToString()
        encoded.append(_VarintBytes(len(serialized)) + serialized if delimited else serialized)
    return b"".join(encoded)
