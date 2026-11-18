import gzip

import pytest
from mitmproxy.test import tflow, tutils

from alfandega.proxy.message import (
    apply_request_text,
    apply_response_text,
    request_to_text,
    response_to_text,
)


def test_request_round_trip_changes_nothing() -> None:
    request = tflow.tflow().request
    before = request.get_state()
    apply_request_text(request, request_to_text(request))
    assert request.get_state() == before


def test_edit_method_url_header_and_body() -> None:
    request = tutils.treq(method=b"GET", content=b"")
    apply_request_text(
        request,
        'POST https://api.test:8443/login?x=1 HTTP/1.1\nX-Role: admin\n\n{"a":1}',
    )
    assert request.method == "POST"
    assert (request.scheme, request.host, request.port) == ("https", "api.test", 8443)
    assert request.path == "/login?x=1"
    assert request.headers["x-role"] == "admin"
    assert request.content == b'{"a":1}'
    assert request.headers["content-length"] == "7"


def test_editing_only_host_header_keeps_it() -> None:
    request = tflow.tflow().request
    request.headers["Host"] = "address"
    text = request_to_text(request).replace("Host: address", "Host: evil.test")
    apply_request_text(request, text)
    assert request.headers["Host"] == "evil.test"
    assert request.host == "address"


def test_body_with_crlf_survives_untouched_edit() -> None:
    request = tutils.treq(content=b"a\r\nb")
    apply_request_text(request, request_to_text(request))
    assert request.content == b"a\r\nb"


def test_gzip_response_body_is_edited_decoded_and_reencoded() -> None:
    response = tutils.tresp(content=b"")
    response.headers["content-encoding"] = "gzip"
    response.text = '{"premium":false}'
    text = response_to_text(response)
    assert '{"premium":false}' in text
    apply_response_text(response, text.replace("false", "true").replace("200 OK", "201 Created"))
    assert gzip.decompress(response.raw_content or b"") == b'{"premium":true}'
    assert (response.status_code, response.reason) == (201, "Created")


def test_binary_body_is_not_corrupted() -> None:
    blob = b"\x89PNG\x00\x01\x02\xff"
    response = tutils.tresp(content=blob)
    text = response_to_text(response)
    assert "não editável" in text
    apply_response_text(response, text.replace("200", "404"))
    assert response.content == blob
    assert response.status_code == 404


@pytest.mark.parametrize(
    "text",
    ["", "GET", "GET not-a-url HTTP/1.1", "GET http://a.test/ HTTP/1.1\nsem-dois-pontos\n\n"],
)
def test_invalid_request_text_changes_nothing(text: str) -> None:
    request = tflow.tflow().request
    before = request.get_state()
    with pytest.raises(ValueError):
        apply_request_text(request, text)
    assert request.get_state() == before


def test_invalid_response_text_changes_nothing() -> None:
    response = tutils.tresp()
    before = response.get_state()
    with pytest.raises(ValueError):
        apply_response_text(response, "HTTP/1.1 abc\n\n")
    assert response.get_state() == before
