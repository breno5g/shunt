"""Mensagem HTTP do mitmproxy <-> texto editável.

Formato: linha inicial, cabeçalhos, linha em branco, corpo.
"""

from __future__ import annotations

from mitmproxy import http
from mitmproxy.net.http import url as url_parser

from ..core import http_text
from ..i18n import tr

# shortcut: corpo binário, grande ou fora de UTF-8 vira marcador e não é editável
# (cabeçalhos fora de UTF-8 também não são tratados); trocar por editor hex/arquivo
# quando isso fizer falta.
MAX_EDITABLE_BYTES = 1_000_000


def _body_text(msg: http.Message) -> str:
    content = msg.get_content(strict=False) or b""
    marker = tr("<corpo não editável aqui: {len} bytes>").format(len=len(content))
    if b"\x00" in content or len(content) > MAX_EDITABLE_BYTES:
        return marker
    text = msg.get_text(strict=False) or ""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return marker
    return text


def _to_text(first_line: str, msg: http.Message) -> str:
    headers = "".join(f"{k}: {v}\n" for k, v in msg.headers.items(multi=True))
    return f"{first_line}\n{headers}\n{_body_text(msg)}"


def request_to_text(request: http.Request) -> str:
    return _to_text(f"{request.method} {request.url} {request.http_version}", request)


def response_to_text(response: http.Response) -> str:
    first = f"{response.http_version} {response.status_code} {response.reason}"
    return _to_text(first.rstrip(), response)


def _apply(msg: http.Message, headers: tuple[http_text.Pair, ...], body: str) -> None:
    old_text = _body_text(msg)
    old_content = msg.get_content(strict=False)
    old_encoding = msg.headers.get("content-encoding")
    msg.headers = http.Headers(
        [
            (k.encode("utf-8", "surrogateescape"), v.encode("utf-8", "surrogateescape"))
            for k, v in headers
        ]
    )
    if body != old_text:
        msg.text = body
    elif old_content and msg.headers.get("content-encoding") != old_encoding:
        # Corpo igual, mas a codificação mudou: recodifica para bater com o cabeçalho.
        msg.content = old_content


def apply_request_text(request: http.Request, text: str) -> None:
    """Aplica o texto editado. Levanta ValueError sem alterar nada se for inválido."""
    parsed = http_text.parse(text)
    parts = parsed.first_line.split()
    if len(parts) < 2:
        raise ValueError(tr("A primeira linha deve ser: MÉTODO URL"))
    method, url = parts[0], parts[1]
    url_parser.parse(url)
    request.method = method
    _apply(request, parsed.headers, parsed.body)
    # Só mexe na URL se ela mudou: o setter reescreve o Host, e quem editou
    # apenas o cabeçalho Host quer que ele fique como digitou.
    if url != request.url:
        request.url = url


def apply_response_text(response: http.Response, text: str) -> None:
    """Aplica o texto editado. Levanta ValueError sem alterar nada se for inválido."""
    parsed = http_text.parse(text)
    parts = parsed.first_line.split(None, 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ValueError(tr("A primeira linha deve ser: HTTP/x STATUS [motivo]"))
    response.status_code = int(parts[1])
    response.reason = parts[2] if len(parts) > 2 else ""
    _apply(response, parsed.headers, parsed.body)
