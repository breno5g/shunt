import json
import socket
import sys
from pathlib import Path

import pytest

from alfandega.core import body_tree
from alfandega.core.body_tree import TreeNode, json_tree, xml_tree


def _leaf(name: str, value: str) -> TreeNode:
    return TreeNode(name, value)


def _nodes(root: TreeNode) -> list[TreeNode]:
    """Todos os nós, sem recursão (as árvores dos testes passam do limite do Python)."""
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


class DescribeJsonTree:
    def test_summarises_objects_and_lists_with_their_item_counts(self) -> None:
        tree = json_tree('{"usuarios": [{"nome": "Ana"}, {}], "vazia": []}')
        assert tree == TreeNode(
            "JSON",
            "{2}",
            (
                TreeNode(
                    "usuarios",
                    "[2]",
                    (TreeNode("[0]", "{1}", (_leaf("nome", '"Ana"'),)), _leaf("[1]", "{0}")),
                ),
                _leaf("vazia", "[0]"),
            ),
        )

    def test_tells_strings_from_numbers_booleans_and_null(self) -> None:
        tree = json_tree('["1", 1, "true", true, false, null, "", "a\\"b\\nç"]')
        assert [child.value for child in tree.children] == [
            '"1"',
            "1",
            '"true"',
            "true",
            "false",
            "null",
            '""',
            '"a\\"b\\nç"',
        ]

    def test_keeps_key_order_and_repeated_keys(self) -> None:
        tree = json_tree('{"z": 1, "a": 2, "z": {"z": 3}, "a": 4}')
        assert [(child.name, child.value) for child in tree.children] == [
            ("z", "1"),
            ("a", "2"),
            ("z", "{1}"),
            ("a", "4"),
        ]

    def test_shows_numbers_as_written(self) -> None:
        huge = "9" * 5000  # passa do limite de dígitos de int() do Python
        tree = json_tree(f"[1.50, 1E400, -0, {huge}, 0.1e-2]")
        assert [child.value for child in tree.children] == ["1.50", "1E400", "-0", huge, "0.1e-2"]

    def test_accepts_a_scalar_document_and_a_leading_bom(self) -> None:
        assert json_tree('"só texto"') == _leaf("JSON", '"só texto"')
        assert json_tree("\ufeff[1]") == TreeNode("JSON", "[1]", (_leaf("[0]", "1"),))

    def test_builds_nesting_deeper_than_the_recursion_limit(self) -> None:
        depth = sys.getrecursionlimit() * 5
        tree = json_tree('{"a":[' * depth + "1" + "]}" * depth)
        assert _depth(tree) == depth * 2 + 1

    def test_reports_nesting_the_parser_cannot_follow_as_invalid(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def overflow(*args: object, **kwargs: object) -> None:
            raise RecursionError("Stack overflow")

        monkeypatch.setattr(json, "loads", overflow)
        with pytest.raises(ValueError, match="aninhado demais"):
            json_tree("[[1]]")

    def test_caps_a_huge_document_and_says_how_much_was_left_out(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(body_tree, "MAX_NODES", 6)
        tree = json_tree('{"a": [10, 11, 12, 13, 14, 15, 16], "b": 1, "c": 2}')
        assert tree == TreeNode(
            "JSON",
            "{3}",
            (
                TreeNode(
                    "a",
                    "[7]",
                    (
                        _leaf("[0]", "10"),
                        _leaf("[1]", "11"),
                        _leaf("[2]", "12"),
                        _leaf("[3]", "13"),
                        _leaf("… mais 3", ""),
                    ),
                ),
                _leaf("… mais 2", ""),
            ),
        )

    def test_keeps_a_million_items_within_the_node_limit(self) -> None:
        tree = json_tree("[" + "0," * 999_999 + "0]")
        assert tree.value == "[1000000]"
        assert len(tree.children) == body_tree.MAX_NODES
        assert tree.children[-1] == _leaf(f"… mais {1_000_000 - body_tree.MAX_NODES + 1}", "")

    @pytest.mark.parametrize(
        "text", ["", "  ", "{", "[1,]", '{"a" 1}', "{'a': 1}", "NaN", "[Infinity]", "[1] x", "<a/>"]
    )
    def test_rejects_text_that_is_not_json(self, text: str) -> None:
        with pytest.raises(ValueError, match="JSON"):
            json_tree(text)


class DescribeXmlTree:
    def test_shows_attributes_text_and_child_elements(self) -> None:
        tree = xml_tree('<pedido id="7" pago="sim"><item>caneta</item><item/><obs> </obs></pedido>')
        assert tree == TreeNode(
            "pedido",
            "<5>",
            (
                _leaf("@id", "7"),
                _leaf("@pago", "sim"),
                _leaf("item", "caneta"),
                _leaf("item", ""),
                _leaf("obs", ""),
            ),
        )

    def test_keeps_the_text_of_an_element_that_also_has_attributes(self) -> None:
        assert xml_tree('<preco moeda="BRL">9,90</preco>') == TreeNode(
            "preco", "<2>", (_leaf("@moeda", "BRL"), _leaf("#text", "9,90"))
        )

    def test_keeps_mixed_content_in_document_order(self) -> None:
        tree = xml_tree("<p>antes <b>forte</b> meio<i/>\n  depois</p>")
        assert [(child.name, child.value) for child in tree.children] == [
            ("#text", "antes"),
            ("b", "forte"),
            ("#text", "meio"),
            ("i", ""),
            ("#text", "depois"),
        ]

    def test_shows_namespaced_names_as_written(self) -> None:
        tree = xml_tree(
            '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns="urn:x">'
            '<soap:Body><resposta soap:id="1"/></soap:Body></soap:Envelope>'
        )
        assert tree == TreeNode(
            "soap:Envelope",
            "<3>",
            (
                _leaf("@xmlns:soap", "http://schemas.xmlsoap.org/soap/envelope/"),
                _leaf("@xmlns", "urn:x"),
                TreeNode(
                    "soap:Body", "<1>", (TreeNode("resposta", "<1>", (_leaf("@soap:id", "1"),)),)
                ),
            ),
        )

    def test_reads_cdata_character_references_and_a_declared_encoding(self) -> None:
        text = '<?xml version="1.0" encoding="ISO-8859-1"?><a>a&#231;&amp;<![CDATA[<ão>]]></a>'
        assert xml_tree(text) == _leaf("a", "aç&<ão>")
        assert xml_tree("\ufeff<a/>") == _leaf("a", "")

    def test_leaves_out_comments_and_processing_instructions(self) -> None:
        assert xml_tree("<?xml-stylesheet href='x'?><a><!-- nota -->1<?alvo dado?></a>") == _leaf(
            "a", "1"
        )

    def test_builds_nesting_deeper_than_the_recursion_limit(self) -> None:
        depth = sys.getrecursionlimit() * 5
        assert _depth(xml_tree("<a>" * depth + "</a>" * depth)) == depth

    def test_caps_a_huge_document_and_says_how_much_was_left_out(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(body_tree, "MAX_NODES", 4)
        tree = xml_tree('<r a="1"><x><y/>texto</x><x/><x/>fim</r>')
        assert tree == TreeNode(
            "r",
            "<5>",
            (
                _leaf("@a", "1"),
                TreeNode("x", "<2>", (_leaf("y", ""), _leaf("… mais 1", ""))),
                _leaf("… mais 3", ""),
            ),
        )

    @pytest.mark.parametrize(
        "text", ["", "texto", "<a>", "<a></b>", "<a/><b/>", "<a>&nbsp;</a>", "<a b=1/>", "{}"]
    )
    def test_rejects_text_that_is_not_well_formed_xml(self, text: str) -> None:
        with pytest.raises(ValueError, match="XML"):
            xml_tree(text)

    def test_rejects_entity_expansion_bombs(self) -> None:
        bomb = (
            '<!DOCTYPE lolz [<!ENTITY lol "lol">'
            '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
            '<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]>'
            "<lolz>&lol3;</lolz>"
        )
        with pytest.raises(ValueError, match="entidade"):
            xml_tree(bomb)

    def test_never_reads_external_entities_or_dtds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def no_network(*args: object, **kwargs: object) -> None:
            raise AssertionError("o parser tentou abrir uma conexão")

        monkeypatch.setattr(socket, "create_connection", no_network)
        monkeypatch.setattr(socket.socket, "connect", no_network)
        secret = tmp_path / "segredo.txt"
        secret.write_text("SEGREDO")
        for declaration in (
            f'<!ENTITY xxe SYSTEM "{secret.as_uri()}">',
            f'<!ENTITY % xxe SYSTEM "{secret.as_uri()}"> %xxe;',
            '<!ENTITY xxe SYSTEM "http://127.0.0.1:9/x">',
        ):
            with pytest.raises(ValueError, match="entidade"):
                xml_tree(f"<!DOCTYPE a [{declaration}]><a>&xxe;</a>")
        xhtml = (
            '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" '
            f'"{secret.as_uri()}"><html>a&nbsp;b</html>'
        )
        assert xml_tree(xhtml) == _leaf("html", "a&nbsp;b")

    def test_rejects_input_over_the_size_limit(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(body_tree, "MAX_XML_CHARS", 10)
        assert xml_tree("<a>123</a>") == _leaf("a", "123")
        with pytest.raises(ValueError, match="grande demais"):
            xml_tree("<a>1234</a>")


class DescribeBodyTree:
    @pytest.mark.parametrize(
        "content_type",
        [
            "application/json",
            "Application/JSON; charset=utf-8",
            "application/problem+json",
            "application/vnd.api+json;charset=utf-8",
        ],
    )
    def test_reads_json_content_types_as_json(self, content_type: str) -> None:
        assert body_tree.body_tree("[1]", content_type) == json_tree("[1]")

    @pytest.mark.parametrize(
        "content_type",
        ["text/xml", "application/xml; charset=utf-8", "image/svg+xml", "application/soap+xml"],
    )
    def test_reads_xml_content_types_as_xml(self, content_type: str) -> None:
        assert body_tree.body_tree("<a>1</a>", content_type) == xml_tree("<a>1</a>")

    @pytest.mark.parametrize("content_type", ["", "text/plain", "application/octet-stream", " ; "])
    def test_sniffs_the_first_character_when_the_type_says_nothing(self, content_type: str) -> None:
        assert body_tree.body_tree(' \n{"a": 1}', content_type) == json_tree('{"a": 1}')
        assert body_tree.body_tree("\r\n\t[1]", content_type) == json_tree("[1]")
        assert body_tree.body_tree("\n<a>1</a>", content_type) == xml_tree("<a>1</a>")
        assert body_tree.body_tree("a=1&b=2", content_type) is None
        assert body_tree.body_tree("", content_type) is None

    def test_does_not_sniff_a_body_of_another_specific_type(self) -> None:
        assert body_tree.body_tree("<p>oi</p>", "text/html") is None
        assert body_tree.body_tree("[1]", "text/javascript") is None

    def test_returns_none_instead_of_raising_for_a_broken_body(self) -> None:
        assert body_tree.body_tree("{quebrado", "application/json") is None
        assert body_tree.body_tree("<a>", "text/xml") is None
        assert body_tree.body_tree("<a>", "") is None
        assert body_tree.body_tree("<a/>", "application/json") is None
