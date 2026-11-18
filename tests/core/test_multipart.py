import random

import pytest

from alfandega.core.multipart import boundary_of, form_pairs, is_locked, with_form

CT = "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxk"
B = "------WebKitFormBoundary7MA4YWxk"  # "--" + boundary, como aparece no corpo

BINARY = f"{chr(0x89)}PNG\r\n{chr(0x1A)}\n{chr(0)}\r\n\r\n--{chr(0xDC80)}{chr(0xFF)} fim\n"

TITLE = 'Content-Disposition: form-data; name="titulo"\r\n\r\nFérias'
PHOTO = (
    'Content-Disposition: form-data; name="foto"; filename="gato.png"\r\n'
    "Content-Type: image/png\r\n"
    "\r\n"
    f"{BINARY}"
)
NOTE = (
    'Content-Disposition: form-data; name="nota"\r\n'
    "Content-Type: text/plain; charset=utf-8\r\n"
    "X-Extra: 1\r\n"
    "\r\n"
    "linha 1\r\nlinha 2"
)
BROWSER = f"{B}\r\n{TITLE}\r\n{B}\r\n{PHOTO}\r\n{B}\r\n{NOTE}\r\n{B}--\r\n"
PHOTO_MARKER = f"⟦parte 2⟧ arquivo gato.png, image/png ({len(BINARY)} caracteres)"


def _field(name: str, value: str, newline: str = "\r\n") -> str:
    return f'Content-Disposition: form-data; name="{name}"{newline}{newline}{value}'


def _body(*parts: str, newline: str = "\r\n") -> str:
    opened = "".join(f"--B{newline}{part}{newline}" for part in parts)
    return f"{opened}--B--{newline}"


SHORT = "multipart/form-data; boundary=B"

VALID_BODIES = {
    "navegador": (BROWSER, CT),
    "só LF": (_body(_field("a", "1", "\n"), _field("b", "2", "\n"), newline="\n"), SHORT),
    "quebras misturadas": ("--B\n" + _field("a", "1\r\n2") + "\n--B\r\n\r\nx\r\n--B--", SHORT),
    "preâmbulo e epílogo": (
        "ignore isto\r\n" + _body(_field("a", "1")) + "epílogo\r\n--B\r\nlixo",
        SHORT,
    ),
    "espaços depois do delimitador": (
        "--B \t\r\n" + _field("a", "1") + "\r\n--B--  \r\n",
        SHORT,
    ),
    "sem delimitador final": (
        "--B\r\n" + _field("a", "1") + "\r\n--B\r\n" + _field("b", "2"),
        SHORT,
    ),
    "cortado depois de um delimitador": ("--B\r\n" + _field("a", "1") + "\r\n--B", SHORT),
    "cortado no meio dos cabeçalhos": ("--B\r\nContent-Disposition: form-data; na", SHORT),
    "formulário vazio": ("--B--\r\n", SHORT),
    "sem quebra no fim": ("--B\r\n" + _field("a", "1") + "\r\n--B--", SHORT),
    "começa com linha em branco": ("\r\n" + _body(_field("a", "1")), SHORT),
    "valores vazios e nomes repetidos": (
        _body(_field("a", ""), _field("a", "x"), _field("", "sem nome"), _field("a", "")),
        SHORT,
    ),
    "valor parecido com o delimitador": (
        _body(_field("a", "--B--x"), _field("b", "x\r\n--Bx\r\n --B\r\n--B-\r\nfim\r\n")),
        SHORT,
    ),
    "parte sem cabeçalhos": (_body("\r\nsolto", "", _field("a", "1")), SHORT),
    "texto que começa como marcador": (_body(_field("a", "⟦parte 1⟧ x"), _field("a", "y")), SHORT),
    "delimitador com caracteres de regex": (
        "--a.b(c)+?\r\n" + _field("x", "a.b(c)+?") + "\r\n--a.b(c)+?--\r\n",
        'multipart/form-data; boundary="a.b(c)+?"',
    ),
}


class DescribeBoundaryOf:
    @pytest.mark.parametrize(
        ("content_type", "boundary"),
        [
            (CT, "----WebKitFormBoundary7MA4YWxk"),
            ('Multipart/Form-Data; charset=utf-8; BOUNDARY="a b:c"', "a b:c"),
            ("multipart/form-data;boundary=x", "x"),
        ],
    )
    def test_reads_plain_and_quoted_boundaries(self, content_type: str, boundary: str) -> None:
        assert boundary_of(content_type) == boundary

    @pytest.mark.parametrize(
        "content_type",
        [
            "",
            "multipart/form-data",
            "multipart/form-data; boundary=",
            "multipart/mixed; boundary=x",
            "application/x-www-form-urlencoded",
            "boundary=x",
        ],
    )
    def test_returns_none_without_a_form_data_boundary(self, content_type: str) -> None:
        assert boundary_of(content_type) is None


class DescribeFormPairs:
    def test_lists_text_fields_in_order_and_marks_the_file_as_locked(self) -> None:
        assert form_pairs(BROWSER, CT) == [
            ("titulo", "Férias"),
            ("foto", PHOTO_MARKER),
            ("nota", "linha 1\r\nlinha 2"),
        ]
        assert [is_locked(value) for _, value in form_pairs(BROWSER, CT)] == [False, True, False]

    @pytest.mark.parametrize(
        ("disposition", "name"),
        [
            ('form-data; name="a\\"b\\\\c"', 'a"b\\c'),
            ("form-data; name=simples", "simples"),
            ('form-data; name="ação e espaço"', "ação e espaço"),
            ("form-data; name*=UTF-8''a%C3%A7%C3%A3o", "ação"),
            ('form-data;\r\n name="dobrado"', "dobrado"),
            ('FORM-DATA; NAME="caixa"', "caixa"),
            ('form-data; name=""', ""),
        ],
    )
    def test_reads_the_field_name_however_it_is_written(self, disposition: str, name: str) -> None:
        body = _body(f"Content-Disposition: {disposition}\r\n\r\nvalor")
        assert form_pairs(body, SHORT) == [(name, "valor")]

    @pytest.mark.parametrize(
        ("headers", "description"),
        [
            ('form-data; name="f"; filename=""', "arquivo , text/plain"),
            ("form-data; name=\"f\"; filename*=UTF-8''a%C3%A7.txt", "arquivo aç.txt, text/plain"),
            ('form-data; name="f"\r\nContent-Type: application/json', "application/json"),
            (
                'form-data; name="f"\r\nContent-Transfer-Encoding: Base64',
                "text/plain base64",
            ),
            ("form-data", "parte sem nome de campo"),
            ('attachment; name="f"', "parte sem nome de campo"),
        ],
    )
    def test_locks_parts_that_are_not_plain_text_fields(
        self, headers: str, description: str
    ) -> None:
        body = _body(f"Content-Disposition: {headers}\r\n\r\nabc")
        [(_, value)] = form_pairs(body, SHORT)
        assert value == f"⟦parte 1⟧ {description} (3 caracteres)"

    def test_locks_a_text_field_whose_content_looks_like_a_marker(self) -> None:
        body, content_type = VALID_BODIES["texto que começa como marcador"]
        assert form_pairs(body, content_type) == [
            ("a", "⟦parte 1⟧ texto reservado (11 caracteres)"),
            ("a", "y"),
        ]

    def test_keeps_repeated_names_and_empty_values(self) -> None:
        body, content_type = VALID_BODIES["valores vazios e nomes repetidos"]
        assert form_pairs(body, content_type) == [
            ("a", ""),
            ("a", "x"),
            ("", "sem nome"),
            ("a", ""),
        ]

    def test_keeps_line_breaks_and_boundary_like_text_inside_values(self) -> None:
        body, content_type = VALID_BODIES["valor parecido com o delimitador"]
        assert form_pairs(body, content_type) == [
            ("a", "--B--x"),
            ("b", "x\r\n--Bx\r\n --B\r\n--B-\r\nfim\r\n"),
        ]

    def test_reads_lf_bodies_and_ignores_preamble_and_epilogue(self) -> None:
        assert form_pairs(*VALID_BODIES["só LF"]) == [("a", "1"), ("b", "2")]
        assert form_pairs(*VALID_BODIES["preâmbulo e epílogo"]) == [("a", "1")]
        assert form_pairs(*VALID_BODIES["quebras misturadas"]) == [
            ("a", "1\r\n2"),
            ("", "⟦parte 2⟧ parte sem nome de campo (1 caracteres)"),
        ]

    def test_reads_a_body_cut_before_the_final_boundary(self) -> None:
        assert form_pairs(*VALID_BODIES["sem delimitador final"]) == [("a", "1"), ("b", "2")]
        assert form_pairs(*VALID_BODIES["cortado depois de um delimitador"]) == [("a", "1")]
        assert form_pairs(*VALID_BODIES["cortado no meio dos cabeçalhos"]) == [
            ("", "⟦parte 1⟧ parte sem nome de campo (34 caracteres)")
        ]
        assert form_pairs(*VALID_BODIES["formulário vazio"]) == []

    @pytest.mark.parametrize(
        ("body", "content_type"),
        [
            ("a=1&b=2", SHORT),
            ("", SHORT),
            ("--Bx\r\n\r\n1\r\n--Bx--", SHORT),
            ("texto --B\r\n", SHORT),
            (BROWSER, "application/x-www-form-urlencoded"),
            (BROWSER, "multipart/form-data"),
        ],
    )
    def test_rejects_a_body_that_is_not_multipart(self, body: str, content_type: str) -> None:
        with pytest.raises(ValueError, match="multipart"):
            form_pairs(body, content_type)
        with pytest.raises(ValueError, match="multipart"):
            with_form(body, content_type, [])


class DescribeWithForm:
    @pytest.mark.parametrize("case", VALID_BODIES)
    def test_returns_the_same_body_when_nothing_was_edited(self, case: str) -> None:
        body, content_type = VALID_BODIES[case]
        assert with_form(body, content_type, form_pairs(body, content_type)) == body

    def test_returns_the_same_body_for_random_bodies(self) -> None:
        tokens = [
            *("--B", "--B--", "--", "\r\n", "\n", "\r", "\r\n\r\n", "\r\n--B\r\n", " ", "\t"),
            *("a", ":", ";", "=", '"', "\\", "⟦", chr(0xDC80), "; filename=y"),
            *('Content-Disposition: form-data; name="x"', "name*=UTF-8''a%C3%A7"),
            *("Content-Type: text/plain", "Content-Type: image/png"),
            *("Content-Transfer-Encoding: base64", _field("x", "")),
        ]
        rng = random.Random(4)
        valid = 0
        for _ in range(20_000):
            body = "".join(rng.choice(tokens) for _ in range(rng.randint(1, 14)))
            try:
                pairs = form_pairs(body, SHORT)
            except ValueError:
                continue
            valid += 1
            assert with_form(body, SHORT, pairs) == body
        assert valid > 1000

    def test_replaces_a_value_and_keeps_everything_else(self) -> None:
        pairs = [("titulo", "Trabalho"), ("foto", PHOTO_MARKER), ("nota", "linha 1\r\nlinha 2")]
        assert with_form(BROWSER, CT, pairs) == BROWSER.replace("Férias", "Trabalho")

    def test_keeps_the_part_headers_of_an_edited_field(self) -> None:
        pairs = [("titulo", "Férias"), ("foto", PHOTO_MARKER), ("nota", "")]
        edited = with_form(BROWSER, CT, pairs)
        assert edited == BROWSER.replace("linha 1\r\nlinha 2", "")
        assert "Content-Type: text/plain; charset=utf-8\r\nX-Extra: 1\r\n\r\n\r\n" in edited

    def test_keeps_the_file_part_untouched_even_under_another_name(self) -> None:
        edited = with_form(BROWSER, CT, [("outro nome", PHOTO_MARKER)])
        assert edited == f"{B}\r\n{PHOTO}\r\n{B}--\r\n"

    def test_adds_a_field_in_the_line_ending_style_of_the_body(self) -> None:
        crlf = _body(_field("a", "1"))
        assert with_form(crlf, SHORT, [("a", "1"), ("novo", "2")]) == _body(
            _field("a", "1"), _field("novo", "2")
        )
        lf = _body(_field("a", "1", "\n"), newline="\n")
        assert with_form(lf, SHORT, [("a", "1"), ("novo", "2")]) == _body(
            _field("a", "1", "\n"), _field("novo", "2", "\n"), newline="\n"
        )

    def test_removes_fields_missing_from_the_pairs(self) -> None:
        assert with_form(BROWSER, CT, [("nota", "x")]) == (
            f"{B}\r\n{NOTE.replace('linha 1\r\nlinha 2', 'x')}\r\n{B}--\r\n"
        )
        assert with_form(BROWSER, CT, []) == f"\r\n{B}--\r\n"

    def test_follows_the_order_of_the_pairs(self) -> None:
        pairs = [("nota", "linha 1\r\nlinha 2"), ("foto", PHOTO_MARKER), ("titulo", "Férias")]
        assert with_form(BROWSER, CT, pairs) == (
            f"{B}\r\n{NOTE}\r\n{B}\r\n{PHOTO}\r\n{B}\r\n{TITLE}\r\n{B}--\r\n"
        )

    def test_matches_repeated_names_in_order(self) -> None:
        body = _body(
            _field("a", "1"),
            'Content-Disposition: form-data; name="a"\r\nX-Segundo: sim\r\n\r\n2',
        )
        edited = with_form(body, SHORT, [("a", "um"), ("a", "dois"), ("a", "três")])
        assert edited == _body(
            _field("a", "um"),
            'Content-Disposition: form-data; name="a"\r\nX-Segundo: sim\r\n\r\ndois',
            _field("a", "três"),
        )

    def test_writes_new_names_so_that_they_are_read_back(self) -> None:
        pairs = [('a"b\\c', "1"), ("ação; x=y", "2"), ("", "3")]
        edited = with_form("--B--\r\n", SHORT, pairs)
        assert form_pairs(edited, SHORT) == pairs
        assert edited.startswith(
            '--B\r\nContent-Disposition: form-data; name="a\\"b\\\\c"\r\n\r\n1'
        )

    def test_rejects_a_new_name_with_a_line_break(self) -> None:
        with pytest.raises(ValueError, match="quebra de linha"):
            with_form("--B--\r\n", SHORT, [("a\r\nX-Injetado: 1", "v")])

    def test_accepts_values_with_line_breaks_and_boundary_like_text(self) -> None:
        body = _body(_field("a", "1"), _field("b", "2"))
        pairs = [("a", "x\r\n--Bx\r\n-- B\r\n"), ("b", "--B fim"), ("c", "\n")]
        assert form_pairs(with_form(body, SHORT, pairs), SHORT) == pairs

    @pytest.mark.parametrize("value", ["--B", "a\r\n--B\r\nb", "a\n--B--\n", "fim\r\n--B  "])
    def test_rejects_a_value_that_contains_the_delimiter(self, value: str) -> None:
        body = _body(_field("a", "1"), _field("b", "2"))
        with pytest.raises(ValueError, match=r"'a'.*delimitador"):
            with_form(body, SHORT, [("a", value), ("b", "2")])

    def test_rejects_a_marker_that_belongs_to_no_part(self) -> None:
        with pytest.raises(ValueError, match="nenhuma parte"):
            with_form(BROWSER, CT, [("foto", PHOTO_MARKER.replace("parte 2", "parte 9"))])
        with pytest.raises(ValueError, match="nenhuma parte"):
            with_form(BROWSER, CT, [("titulo", "⟦ digitado pelo usuário")])

    def test_keeps_a_missing_final_boundary_missing(self) -> None:
        body, content_type = VALID_BODIES["sem delimitador final"]
        assert with_form(body, content_type, [("a", "1"), ("b", "dois"), ("c", "3")]) == (
            _body(_field("a", "1"), _field("b", "dois"), _field("c", "3")).removesuffix(
                "\r\n--B--\r\n"
            )
        )
        assert with_form(body, content_type, []) == "--B--\r\n"

    def test_adds_fields_to_an_empty_form(self) -> None:
        assert with_form("--B--\r\n", SHORT, [("a", "linha\n")]) == _body(_field("a", "linha\n"))
