from typing import ClassVar

import pytest
from mitmproxy import http
from mitmproxy.test import tflow

from alfandega.core.location import Location
from alfandega.core.settings import Rewrite, RewriteRule, RewriteSet
from alfandega.proxy.rewrite import (
    apply_rule,
    replace_value,
    rewrite_indexed,
    rewrite_pairs,
    rewrite_request,
    rewrite_response,
    validate,
)


def _flow() -> http.HTTPFlow:
    flow = tflow.tflow(resp=True)
    flow.request.url = "http://site.com/api/users?id=7&debug=0"
    flow.request.headers["X-Token"] = "abc-123"
    return flow


class DescribeReplaceValue:
    def test_replaces_the_whole_value_when_the_match_is_blank(self) -> None:
        assert replace_value("antigo", RewriteRule(new_value="novo")) == "novo"

    def test_replaces_literal_text_everywhere_or_only_first(self) -> None:
        rule = RewriteRule(match_value="a", new_value="b")
        assert replace_value("banana", rule) == "bbnbnb"
        first_only = RewriteRule(match_value="a", new_value="b", replace_all=False)
        assert replace_value("banana", first_only) == "bbnana"

    def test_returns_none_when_nothing_matches(self) -> None:
        assert replace_value("banana", RewriteRule(match_value="x", new_value="y")) is None

    def test_ignores_case_unless_asked_not_to(self) -> None:
        assert replace_value("ABC", RewriteRule(match_value="b", new_value="-")) == "A-C"
        strict = RewriteRule(match_value="b", new_value="-", case_sensitive=True)
        assert replace_value("ABC", strict) is None

    def test_supports_regex_with_perl_style_groups(self) -> None:
        rule = RewriteRule(match_value=r"(\w+)@(\w+)", match_value_regex=True, new_value="$2 at $1")
        assert replace_value("eu@casa", rule) == "casa at eu"

    def test_treats_literal_patterns_and_backslashes_literally(self) -> None:
        rule = RewriteRule(match_value="a.c", new_value=r"C:\n")
        assert replace_value("abc a.c", rule) == r"abc C:\n"

    def test_matches_the_whole_value_only_when_asked(self) -> None:
        whole = RewriteRule(match_value="ban", new_value="x", match_whole_value=True)
        assert replace_value("banana", whole) is None
        assert replace_value("ban", whole) == "x"

    def test_validate_rejects_a_broken_regex(self) -> None:
        with pytest.raises(ValueError):
            validate(RewriteRule(match_value="(", match_value_regex=True))
        validate(RewriteRule(match_value="(", match_value_regex=False))


class DescribeRewritePairs:
    PAIRS: ClassVar[list[tuple[str, str]]] = [
        ("Accept", "*/*"),
        ("X-Token", "alpha beta alpha"),
        ("x-token", "gamma"),
    ]

    def test_adds_a_pair_once_when_there_is_no_condition(self) -> None:
        rule = RewriteRule(kind="Add Header", new_name="X-New", new_value="1")
        assert rewrite_pairs(self.PAIRS, rule) == [*self.PAIRS, ("X-New", "1")]

    def test_adds_nothing_when_the_condition_matches_nothing(self) -> None:
        rule = RewriteRule(kind="Add Header", match_name="Missing", new_name="X-New")
        assert rewrite_pairs(self.PAIRS, rule) == self.PAIRS

    def test_adds_one_pair_per_matching_item_with_its_value_substituted(self) -> None:
        by_value = RewriteRule(
            kind="Add Header", match_value="beta", new_name="X-New", new_value="1"
        )
        assert rewrite_pairs(self.PAIRS, by_value)[3:] == [("X-New", "alpha 1 alpha")]
        by_name = RewriteRule(
            kind="Add Header", match_name="x-.*", match_name_regex=True, new_name="N", new_value="1"
        )
        assert rewrite_pairs(self.PAIRS, by_name)[3:] == [("N", "1"), ("N", "1")]
        groups = RewriteRule(
            kind="Add Header",
            match_value=r"(\w+) beta",
            match_value_regex=True,
            new_name="N",
            new_value="got-$1",
        )
        assert rewrite_pairs(self.PAIRS, groups)[3:] == [("N", "got-alpha alpha")]

    def test_copies_the_matched_value_when_the_new_value_is_blank(self) -> None:
        rule = RewriteRule(kind="Add Header", match_name="Accept", new_name="X-Copy")
        assert rewrite_pairs(self.PAIRS, rule)[3:] == [("X-Copy", "*/*")]

    def test_removes_by_name_and_respects_the_case_option(self) -> None:
        rule = RewriteRule(kind="Remove Header", match_name="x-token")
        assert rewrite_pairs(self.PAIRS, rule) == [("Accept", "*/*")]
        strict = RewriteRule(kind="Remove Header", match_name="x-token", case_sensitive=True)
        assert rewrite_pairs(self.PAIRS, strict) == self.PAIRS[:2]

    def test_removes_by_name_and_value(self) -> None:
        rule = RewriteRule(kind="Remove Header", match_name="X-Token", match_value="gamma")
        assert rewrite_pairs(self.PAIRS, rule) == self.PAIRS[:2]

    def test_modifies_the_value_and_or_the_name(self) -> None:
        value = RewriteRule(match_name="Accept", new_value="text/html")
        assert rewrite_pairs(self.PAIRS, value)[0] == ("Accept", "text/html")
        rename = RewriteRule(match_name="Accept", new_name="X-Accept")
        assert rewrite_pairs(self.PAIRS, rename)[0] == ("X-Accept", "*/*")
        partial = RewriteRule(match_name="X-Token", match_value="beta", new_value="B")
        assert rewrite_pairs(self.PAIRS, partial)[1:] == [
            ("X-Token", "alpha B alpha"),
            ("x-token", "gamma"),
        ]

    def test_leaves_the_value_alone_when_the_new_value_is_blank(self) -> None:
        rule = RewriteRule(match_name="X-Token", match_value="beta")
        assert rewrite_pairs(self.PAIRS, rule) == self.PAIRS

    def test_tells_which_pairs_were_left_intact(self) -> None:
        rule = RewriteRule(match_name="Accept", new_value="text/html")
        assert [origin for _, origin in rewrite_indexed(self.PAIRS, rule)] == [None, 1, 2]


class DescribeApplyRule:
    def test_changes_headers_of_the_phase_being_processed(self) -> None:
        flow = _flow()
        rule = RewriteRule(kind="Modify Header", match_name="x-token", new_value="novo")
        apply_rule(rule, flow, "request")
        assert flow.request.headers["X-Token"] == "novo"
        add = RewriteRule(kind="Add Header", new_name="X-Frame-Options", new_value="DENY")
        apply_rule(add, flow, "response")
        assert flow.response and flow.response.headers["X-Frame-Options"] == "DENY"
        assert "X-Frame-Options" not in flow.request.headers

    def test_rewrites_host_path_and_url(self) -> None:
        flow = _flow()
        apply_rule(RewriteRule(kind="Host", new_value="staging.site.com:8080"), flow, "request")
        assert (flow.request.host, flow.request.port) == ("staging.site.com", 8080)
        apply_rule(RewriteRule(kind="Path", match_value="/api", new_value="/v2"), flow, "request")
        assert flow.request.path == "/v2/users?id=7&debug=0"
        url = RewriteRule(kind="URL", match_value="http://", new_value="https://")
        apply_rule(url, flow, "request")
        assert flow.request.scheme == "https"

    def test_adds_modifies_and_removes_query_params(self) -> None:
        flow = _flow()
        add = RewriteRule(kind="Add Query Param", new_name="admin", new_value="1 2")
        modify = RewriteRule(kind="Modify Query Param", match_name="debug", new_value="1")
        remove = RewriteRule(kind="Remove Query Param", match_name="id")
        for rule in (add, modify, remove):
            apply_rule(rule, flow, "request")
        assert flow.request.path == "/api/users?debug=1&admin=1%202"

    def test_leaves_the_query_byte_for_byte_when_nothing_matches(self) -> None:
        flow = _flow()
        flow.request.path = "/api?flag&a=x+y&b=%7e"
        apply_rule(RewriteRule(kind="Remove Query Param", match_name="ausente"), flow, "request")
        assert flow.request.path == "/api?flag&a=x+y&b=%7e"
        modify = RewriteRule(kind="Modify Query Param", match_name="b", new_value="2")
        apply_rule(modify, flow, "request")
        # Quando algo muda, a query inteira é recodificada; "flag" continua sem "=".
        assert flow.request.path == "/api?flag&a=x%20y&b=2"

    def test_url_rules_ignore_the_query_and_keep_it(self) -> None:
        flow = _flow()
        flow.request.url = "http://site.com/alpha/alpha?q=alpha"
        apply_rule(RewriteRule(kind="URL", match_value="alpha", new_value="beta"), flow, "request")
        assert flow.request.url == "http://site.com/beta/beta?q=alpha"

    def test_url_part_rules_do_nothing_without_a_new_value(self) -> None:
        flow = _flow()
        for kind in ("Host", "Path", "URL"):
            apply_rule(RewriteRule(kind=kind, match_value="site"), flow, "request")
            apply_rule(RewriteRule(kind=kind, match_value="api"), flow, "request")
        assert flow.request.url == "http://site.com/api/users?id=7&debug=0"

    def test_ignores_url_rules_on_the_response_phase(self) -> None:
        flow = _flow()
        apply_rule(RewriteRule(kind="Path", new_value="/outro"), flow, "response")
        assert flow.request.path == "/api/users?id=7&debug=0"

    def test_rewrites_the_response_status(self) -> None:
        flow = _flow()
        rule = RewriteRule(kind="Response Status", match_value="200", new_value="404 Not Found")
        apply_rule(rule, flow, "response")
        assert flow.response
        assert (flow.response.status_code, flow.response.reason) == (404, "Not Found OK")
        whole = RewriteRule(kind="Response Status", new_value="503 Fora do ar")
        apply_rule(whole, flow, "response")
        assert (flow.response.status_code, flow.response.reason) == (503, "Fora do ar")
        apply_rule(RewriteRule(kind="Response Status", new_value="sem número"), flow, "response")
        assert flow.response.status_code == 503

    def test_rewrites_the_body_and_fixes_the_length(self) -> None:
        flow = _flow()
        assert flow.response
        flow.response.text = '{"premium":false}'
        rule = RewriteRule(kind="Body", match_value="false", new_value="true")
        apply_rule(rule, flow, "response")
        assert flow.response.content == b'{"premium":true}'
        assert flow.response.headers["content-length"] == "16"

    def test_a_body_rule_delivers_a_compressed_message_uncompressed(self) -> None:
        flow = _flow()
        assert flow.response
        flow.response.headers["content-type"] = "application/json"
        flow.response.headers["content-encoding"] = "gzip"
        flow.response.text = '{"a":1}'
        apply_rule(RewriteRule(kind="Body", match_value="ausente", new_value="x"), flow, "response")
        assert "content-encoding" not in flow.response.headers
        assert flow.response.raw_content == b'{"a":1}'

    def test_body_rules_skip_binary_types_and_empty_bodies(self) -> None:
        flow = _flow()
        assert flow.response
        flow.response.headers["content-type"] = "image/png"
        flow.response.content = b"\x89PNG false"
        apply_rule(
            RewriteRule(kind="Body", match_value="false", new_value="true"), flow, "response"
        )
        assert flow.response.content == b"\x89PNG false"
        assert flow.response.headers["content-type"] == "image/png"

        flow.request.content = b""
        apply_rule(RewriteRule(kind="Body", new_value="preenchido"), flow, "request")
        assert flow.request.content == b""

    def test_body_rules_keep_the_declared_charset(self) -> None:
        flow = _flow()
        assert flow.response
        flow.response.headers["content-type"] = "text/plain; charset=iso-8859-1"
        flow.response.content = "ação".encode("latin-1")
        apply_rule(
            RewriteRule(kind="Body", match_value="ação", new_value="opção"), flow, "response"
        )
        assert flow.response.content == "opção".encode("latin-1")
        assert flow.response.headers["content-type"] == "text/plain; charset=iso-8859-1"


class DescribeRewriteSets:
    RULE: ClassVar[RewriteRule] = RewriteRule(
        kind="Add Header", new_name="X-Applied", new_value="1"
    )
    ON_RESPONSE: ClassVar[RewriteRule] = RewriteRule(
        kind="Add Header", new_name="X-Resp", new_value="1", on_request=False, on_response=True
    )
    MOVE: ClassVar[RewriteRule] = RewriteRule(
        kind="Path", match_value="/antes", new_value="/depois"
    )

    def _exchange(self, config: Rewrite, url: str = "http://a.com/") -> http.HTTPFlow:
        flow = _flow()
        flow.request.url = url
        flow.request.headers["Host"] = flow.request.host
        rewrite_response(config, flow, rewrite_request(config, flow))
        return flow

    def _applied(self, config: Rewrite, url: str = "http://a.com/") -> bool:
        return "X-Applied" in self._exchange(config, url).request.headers

    def test_applies_sets_without_locations_everywhere(self) -> None:
        assert self._applied(Rewrite(sets=(RewriteSet(rules=(self.RULE,)),)))

    def test_skips_when_the_tool_set_or_rule_is_disabled(self) -> None:
        active = RewriteSet(rules=(self.RULE,))
        assert not self._applied(Rewrite(enabled=False, sets=(active,)))
        assert not self._applied(Rewrite(sets=(RewriteSet(enabled=False, rules=(self.RULE,)),)))
        off = RewriteRule(kind="Add Header", new_name="X-Applied", new_value="1", enabled=False)
        assert not self._applied(Rewrite(sets=(RewriteSet(rules=(off,)),)))

    def test_honours_the_locations_of_the_set(self) -> None:
        scoped = Rewrite(
            sets=(RewriteSet(locations=(Location(host="a.com"),), rules=(self.RULE,)),)
        )
        assert self._applied(scoped, "http://a.com/")
        assert not self._applied(scoped, "http://b.com/")

    def test_honours_the_request_and_response_flags_for_header_rules(self) -> None:
        flow = self._exchange(Rewrite(sets=(RewriteSet(rules=(self.ON_RESPONSE,)),)))
        assert flow.response
        assert "X-Resp" not in flow.request.headers and "X-Resp" in flow.response.headers

    def test_url_rules_apply_whatever_the_phase_boxes_say(self) -> None:
        unchecked = RewriteRule(
            kind="Path", match_value="/api", new_value="/v2", on_request=False, on_response=False
        )
        flow = self._exchange(Rewrite(sets=(RewriteSet(rules=(unchecked,)),)), "http://a.com/api/x")
        assert flow.request.path == "/v2/x"

    def test_header_rules_match_the_url_left_by_the_url_rules_of_any_set(self) -> None:
        on_new = RewriteSet(locations=(Location(path="/depois/*"),), rules=(self.RULE,))
        on_old = RewriteSet(locations=(Location(path="/antes/*"),), rules=(self.RULE,))
        move = RewriteSet(rules=(self.MOVE,))
        # A ordem dos conjuntos não importa: as regras de URL de todos rodam primeiro.
        assert self._applied(Rewrite(sets=(on_new, move)), "http://a.com/antes/x")
        assert self._applied(Rewrite(sets=(move, on_new)), "http://a.com/antes/x")
        assert not self._applied(Rewrite(sets=(move, on_old)), "http://a.com/antes/x")

    def test_response_rules_follow_the_sets_that_matched_the_request(self) -> None:
        moved_itself = RewriteSet(
            locations=(Location(path="/antes/*"),), rules=(self.MOVE, self.ON_RESPONSE)
        )
        flow = self._exchange(Rewrite(sets=(moved_itself,)), "http://a.com/antes/x")
        assert flow.response and "X-Resp" in flow.response.headers

        late = RewriteSet(locations=(Location(path="/antes/*"),), rules=(self.ON_RESPONSE,))
        flow = self._exchange(
            Rewrite(sets=(RewriteSet(rules=(self.MOVE,)), late)), "http://a.com/antes/x"
        )
        assert flow.response and "X-Resp" not in flow.response.headers

    def test_matches_the_response_again_when_the_request_was_not_seen(self) -> None:
        flow = _flow()
        rewrite_response(Rewrite(sets=(RewriteSet(rules=(self.ON_RESPONSE,)),)), flow, None)
        assert flow.response and "X-Resp" in flow.response.headers
