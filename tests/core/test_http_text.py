import pytest

from alfandega.core import http_text
from alfandega.core.http_text import MessageText

REQUEST = (
    "POST https://site.com/login?next=%2Fhome&x=1 HTTP/1.1\n"
    "Host: site.com\n"
    "Cookie: sessao=abc; tema=escuro\n"
    "Content-Type: application/x-www-form-urlencoded\n"
    "\n"
    "user=ana&senha=a%20b"
)


class DescribeParseAndRender:
    def test_round_trips_a_message(self) -> None:
        assert http_text.parse(REQUEST).render() == REQUEST

    def test_keeps_crlf_inside_the_body(self) -> None:
        parsed = http_text.parse("GET / HTTP/1.1\r\nA: 1\r\n\r\nlinha1\r\nlinha2")
        assert parsed == MessageText("GET / HTTP/1.1", (("A", "1"),), "linha1\r\nlinha2")

    def test_accepts_a_message_without_headers_or_body(self) -> None:
        assert http_text.parse("GET / HTTP/1.1") == MessageText("GET / HTTP/1.1", (), "")

    def test_rejects_a_malformed_header(self) -> None:
        with pytest.raises(ValueError):
            http_text.parse("GET / HTTP/1.1\nsem-dois-pontos\n\n")


class DescribeStructuredParts:
    message = http_text.parse(REQUEST)

    def test_reads_and_replaces_the_query(self) -> None:
        assert http_text.query_pairs(self.message) == [("next", "/home"), ("x", "1")]
        changed = http_text.with_query(self.message, [("x", "2"), ("novo", "a b")])
        assert changed.first_line == "POST https://site.com/login?x=2&novo=a+b HTTP/1.1"
        assert http_text.with_query(self.message, []).first_line == (
            "POST https://site.com/login HTTP/1.1"
        )

    def test_reads_and_replaces_cookies(self) -> None:
        assert http_text.cookie_pairs(self.message) == [("sessao", "abc"), ("tema", "escuro")]
        changed = http_text.with_cookies(self.message, [("sessao", "roubada")])
        assert changed.header("cookie") == "sessao=roubada"
        assert [name for name, _ in changed.headers] == ["Host", "Cookie", "Content-Type"]
        assert "Cookie" not in dict(http_text.with_cookies(self.message, []).headers)

    def test_adds_the_cookie_header_when_there_was_none(self) -> None:
        bare = http_text.parse("GET http://a.com/ HTTP/1.1\nHost: a.com\n\n")
        assert http_text.cookie_pairs(bare) == []
        assert http_text.with_cookies(bare, [("a", "1")]).headers[-1] == ("Cookie", "a=1")

    def test_reads_and_replaces_a_form_body(self) -> None:
        assert http_text.is_form(self.message)
        assert http_text.form_pairs(self.message) == [("user", "ana"), ("senha", "a b")]
        assert http_text.with_form(self.message, [("user", "admin")]).body == "user=admin"

    def test_reindents_a_json_body_or_explains_why_not(self) -> None:
        message = MessageText("POST / HTTP/1.1", (), '{"a":[1,2],"ç":true}')
        assert http_text.with_pretty_json(message).body == (
            '{\n  "a": [\n    1,\n    2\n  ],\n  "ç": true\n}'
        )
        with pytest.raises(ValueError):
            http_text.with_pretty_json(self.message)

    def test_rejects_a_first_line_without_a_url(self) -> None:
        with pytest.raises(ValueError):
            http_text.query_pairs(MessageText("GET", (), ""))


class DescribeMultipartForms:
    BODY = (
        "--X\r\n"
        'Content-Disposition: form-data; name="user"\r\n\r\n'
        "ana\r\n"
        "--X\r\n"
        'Content-Disposition: form-data; name="foto"; filename="a.png"\r\n'
        "Content-Type: image/png\r\n\r\n"
        "PNGDATA\r\n"
        "--X--\r\n"
    )
    message = MessageText(
        "POST http://a.com/ HTTP/1.1", (("Content-Type", "multipart/form-data; boundary=X"),), BODY
    )

    def test_lists_text_fields_and_marks_files_as_locked(self) -> None:
        pairs = http_text.form_pairs(self.message)
        assert pairs[0] == ("user", "ana")
        assert pairs[1][0] == "foto" and pairs[1][1].startswith("⟦")

    def test_edits_a_text_field_and_keeps_the_file_part_intact(self) -> None:
        pairs = http_text.form_pairs(self.message)
        changed = http_text.with_form(self.message, [("user", "admin"), pairs[1]])
        assert changed.body == self.BODY.replace("ana", "admin")
        assert http_text.with_form(self.message, pairs).body == self.BODY


class DescribeStatusLine:
    def test_explains_a_status_that_is_not_obvious(self) -> None:
        assert http_text.status_line(404, "Not Found") == (
            "404 Not Found — o servidor não achou o recurso"
        )

    def test_leaves_an_obvious_or_unknown_status_alone(self) -> None:
        assert http_text.status_line(200, "OK") == "200 OK"
        assert http_text.status_line(799, "Custom") == "799 Custom"
