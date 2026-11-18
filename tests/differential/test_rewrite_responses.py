"""Rewrite: Response Status, Body e a organização em conjuntos, comparados com o Charles."""

import pytest

from alfandega.core.location import Location
from alfandega.core.settings import RewriteRule, RewriteSet

from .harness import Call, Lab, Reply, assert_same, requires_charles
from .rewrite_cases import RuleCase, get, on_response, rewrite_scenario, rule

PLAIN = get("/x")
NOT_FOUND = Call("/x", reply=Reply(status=404, reason="Not Found"))
GZIPPED = Call("/x", headers=(("Accept-Encoding", "gzip"),), reply=Reply(gzipped=True))


def text(body: str, content_type: str = "text/plain", encoding: str = "utf-8") -> Call:
    reply = Reply(headers=(("Content-Type", content_type),), body=body.encode(encoding))
    return Call("/x", reply=reply)


def post(body: bytes, *headers: tuple[str, str]) -> Call:
    return Call("/x", method="POST", headers=headers, body=body)


def scoped(path: str, *rules: RewriteRule, enabled: bool = True) -> RewriteSet:
    return RewriteSet(enabled=enabled, locations=(Location(path=path),), rules=rules)


STATUS = (
    RuleCase(
        "status_blank_match_new_code_and_reason",
        (on_response("Response Status", new_value="418 Teapot"),),
        (PLAIN,),
    ),
    RuleCase(
        "status_blank_match_new_code_only",
        (on_response("Response Status", new_value="404"),),
        (PLAIN,),
    ),
    RuleCase(
        "status_match_code",
        (on_response("Response Status", match_value="200", new_value="201"),),
        (PLAIN, NOT_FOUND),
    ),
    RuleCase(
        "status_whole_value_match_code_only",
        (
            on_response(
                "Response Status",
                match_value="200",
                match_whole_value=True,
                new_value="202 Accepted",
            ),
        ),
        (PLAIN,),
    ),
    RuleCase(
        "status_whole_value_match_code_and_reason",
        (
            on_response(
                "Response Status",
                match_value="200 OK",
                match_whole_value=True,
                new_value="202 Accepted",
            ),
        ),
        (PLAIN,),
    ),
    RuleCase(
        "status_match_reason",
        (on_response("Response Status", match_value="Not Found", new_value="Gone Away"),),
        (NOT_FOUND,),
    ),
    RuleCase(
        "status_regex_groups",
        (
            on_response(
                "Response Status",
                match_value="(\\d)0(\\d) (.*)",
                match_value_regex=True,
                new_value="5$1$2 Was $3",
            ),
        ),
        (NOT_FOUND,),
    ),
    RuleCase(
        "status_regex_reveals_matched_text",
        (
            on_response(
                "Response Status",
                match_value="^(.*)$",
                match_value_regex=True,
                new_value="299 [$1]",
            ),
        ),
        (NOT_FOUND,),
    ),
    RuleCase(
        "status_new_value_is_not_a_number",
        (on_response("Response Status", new_value="abc"),),
        (PLAIN,),
    ),
    RuleCase(
        "status_new_value_is_reason_only_after_match",
        (on_response("Response Status", match_value="OK", new_value="Fine"),),
        (PLAIN,),
    ),
    RuleCase(
        "status_blank_new_value",
        (on_response("Response Status", match_value="200"),),
        (PLAIN,),
    ),
    RuleCase(
        "status_rule_with_only_request_checked",
        (rule("Response Status", new_value="418 Teapot"),),
        (PLAIN,),
    ),
    RuleCase(
        "status_rule_with_no_phase_checked",
        (rule("Response Status", on_request=False, new_value="418 Teapot"),),
        (PLAIN,),
    ),
)

BODY = (
    RuleCase(
        "body_response_literal_replace",
        (on_response("Body", match_value="true", new_value="false"),),
        (PLAIN,),
    ),
    RuleCase(
        "body_response_replace_all",
        (on_response("Body", match_value="aa", new_value="c"),),
        (text("aa bb aa"),),
    ),
    RuleCase(
        "body_response_replace_first",
        (on_response("Body", match_value="aa", new_value="c", replace_all=False),),
        (text("aa bb aa"),),
    ),
    RuleCase(
        "body_response_regex_groups",
        (
            on_response(
                "Body",
                match_value='"(\\w+)":(\\w+)',
                match_value_regex=True,
                new_value='"$2":"$1"',
            ),
        ),
        (PLAIN,),
    ),
    RuleCase(
        "body_response_whole_value_match",
        (on_response("Body", match_value="aa bb aa", match_whole_value=True, new_value="gone"),),
        (text("aa bb aa"), text("aa bb aa cc")),
    ),
    RuleCase(
        "body_response_blank_match_replaces_everything",
        (on_response("Body", new_value="replaced"),),
        (PLAIN,),
    ),
    RuleCase(
        "body_response_blank_new_value",
        (on_response("Body", match_value="true"),),
        (PLAIN,),
    ),
    RuleCase(
        "body_response_ignoring_case",
        (on_response("Body", match_value="TRUE", new_value="false"),),
        (PLAIN,),
    ),
    RuleCase(
        "body_response_case_sensitive",
        (on_response("Body", match_value="TRUE", case_sensitive=True, new_value="false"),),
        (PLAIN,),
    ),
    RuleCase(
        "body_response_regex_across_lines",
        (on_response("Body", match_value="one.two", match_value_regex=True, new_value="joined"),),
        (text("one\ntwo"),),
    ),
    RuleCase(
        "body_response_regex_line_anchor",
        (on_response("Body", match_value="^two", match_value_regex=True, new_value="2"),),
        (text("one\ntwo"),),
    ),
    RuleCase(
        "body_response_gzip",
        (on_response("Body", match_value="true", new_value="false"),),
        (GZIPPED,),
    ),
    RuleCase(
        "body_response_gzip_when_text_does_not_match",
        (on_response("Body", match_value="zzz", new_value="false"),),
        (GZIPPED,),
    ),
    RuleCase(
        "body_response_gzip_with_only_a_header_rule",
        (on_response("Add Header", new_name="X-New", new_value="1"),),
        (GZIPPED,),
    ),
    RuleCase(
        "body_response_latin1_declared",
        (on_response("Body", match_value="true", new_value="false"),),
        (text("café=true", "text/plain; charset=iso-8859-1", "iso-8859-1"),),
    ),
    RuleCase(
        "body_response_utf8_declared",
        (on_response("Body", match_value="true", new_value="não"),),
        (text("ação=true", "text/plain; charset=utf-8"),),
    ),
    RuleCase(
        "body_response_utf8_undeclared",
        (on_response("Body", match_value="true", new_value="não"),),
        (text("ação=true"),),
    ),
    RuleCase(
        "body_response_binary",
        (on_response("Body", match_value="true", new_value="false"),),
        (
            Call(
                "/x",
                reply=Reply(
                    headers=(("Content-Type", "application/octet-stream"),),
                    body=b"\xff\xfe\x00true\x80\x81",
                ),
            ),
        ),
    ),
    RuleCase(
        "body_response_image_type",
        (on_response("Body", match_value="true", new_value="false"),),
        (text("is-true", "image/png"),),
    ),
    RuleCase(
        "body_response_without_content_type",
        (on_response("Body", match_value="true", new_value="false"),),
        (Call("/x", reply=Reply(headers=(), body=b"is-true")),),
    ),
    RuleCase(
        "body_response_empty_with_blank_match",
        (on_response("Body", new_value="filled"),),
        (Call("/x", reply=Reply(body=b"")),),
    ),
    RuleCase(
        "body_response_rule_ignores_request",
        (on_response("Body", match_value="alpha", new_value="beta"),),
        (post(b"name=alpha"),),
    ),
    RuleCase(
        "body_rule_with_no_phase_checked",
        (rule("Body", on_request=False, match_value="true", new_value="false"),),
        (post(b"flag=true"),),
    ),
    RuleCase(
        "body_request_literal_replace",
        (rule("Body", match_value="alpha", new_value="longer-beta"),),
        (post(b"name=alpha&other=alpha", ("Content-Type", "application/x-www-form-urlencoded")),),
    ),
    RuleCase(
        "body_request_rule_ignores_response",
        (rule("Body", match_value="true", new_value="false"),),
        (post(b"flag=true"),),
    ),
    RuleCase(
        "body_request_blank_match_on_request_without_body",
        (rule("Body", new_value="filled"),),
        (PLAIN,),
    ),
)

SETS = (
    RuleCase(
        "set_applies_rules_in_order_add_then_modify",
        (
            rule("Add Header", new_name="X-A", new_value="1"),
            rule("Modify Header", match_name="X-A", new_value="2"),
        ),
        (PLAIN,),
    ),
    RuleCase(
        "set_applies_rules_in_order_modify_then_add",
        (
            rule("Modify Header", match_name="X-A", new_value="2"),
            rule("Add Header", new_name="X-A", new_value="1"),
        ),
        (PLAIN,),
    ),
    RuleCase(
        "set_feeds_each_rule_the_result_of_the_previous",
        (
            rule("Modify Header", match_name="X-Tag", match_value="alpha", new_value="beta"),
            rule("Modify Header", match_name="X-Tag", match_value="beta", new_value="gamma"),
        ),
        (get("/x", ("X-Tag", "alpha beta")),),
    ),
    RuleCase(
        "set_skips_disabled_rule",
        (
            rule("Add Header", new_name="X-Off", new_value="1", enabled=False),
            rule("Add Header", new_name="X-On", new_value="1"),
        ),
        (PLAIN,),
    ),
    RuleCase(
        "set_disabled",
        (),
        (PLAIN,),
        sets=(
            scoped("/{case}/*", rule("Add Header", new_name="X-Off", new_value="1"), enabled=False),
        ),
    ),
    RuleCase(
        "set_limited_by_location",
        (),
        (get("/in/x"), get("/out/x")),
        sets=(scoped("/{case}/in/*", rule("Add Header", new_name="X-In", new_value="1")),),
    ),
    RuleCase(
        "set_with_two_locations",
        (),
        (get("/one/x"), get("/two/x"), get("/three/x")),
        sets=(
            RewriteSet(
                locations=(Location(path="/{case}/one/*"), Location(path="/{case}/two/*")),
                rules=(rule("Add Header", new_name="X-In", new_value="1"),),
            ),
        ),
    ),
    RuleCase(
        "set_order_between_two_matching_sets",
        (),
        (PLAIN,),
        sets=(
            scoped("/{case}/*", rule("Add Header", new_name="X-A", new_value="1")),
            scoped("/{case}/*", rule("Modify Header", match_name="X-A", new_value="2")),
        ),
    ),
    RuleCase(
        "set_response_rule_after_path_was_rewritten",
        (),
        (get("/before/x"),),
        sets=(
            scoped(
                "/{case}/before/*",
                rule("Path", match_value="/before/", new_value="/after/"),
                on_response("Add Header", new_name="X-Resp", new_value="1"),
            ),
        ),
    ),
    RuleCase(
        "set_located_at_the_original_path_after_rewrite",
        (),
        (get("/before/x"),),
        sets=(
            scoped("/{case}/before/*", rule("Path", match_value="/before/", new_value="/after/")),
            scoped(
                "/{case}/before/*",
                rule("Add Header", new_name="X-Second", new_value="1"),
                on_response("Add Header", new_name="X-Resp", new_value="1"),
            ),
        ),
    ),
    RuleCase(
        "set_located_at_the_rewritten_path",
        (),
        (get("/before/x"),),
        sets=(
            scoped("/{case}/before/*", rule("Path", match_value="/before/", new_value="/after/")),
            scoped(
                "/{case}/after/*",
                rule("Add Header", new_name="X-Second", new_value="1"),
                on_response("Add Header", new_name="X-Resp", new_value="1"),
            ),
        ),
    ),
)

# O que o Charles faz vs o que o Alfândega faz, caso a caso (viram xfail estrito).
KNOWN_DIFFERENCES = {
    "status_blank_match_new_code_only": (
        "Charles ignores a replacement that is only a code ('404' leaves 200 OK); "
        "Alfândega sets 404 with an empty reason"
    ),
}

SCENARIO = rewrite_scenario("rewrite-responses", STATUS + BODY + SETS).differing(KNOWN_DIFFERENCES)

pytestmark = [pytest.mark.charles, requires_charles]


class DescribeRewriteResponseStatus:
    def test_runs_with_the_tool_active_in_charles(self, lab: Lab) -> None:
        (exchange,) = lab.run(SCENARIO)["status_blank_match_new_code_and_reason"].charles
        assert exchange.got.status == 418

    @pytest.mark.parametrize("case_id", SCENARIO.params("status_"))
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)


class DescribeRewriteBody:
    @pytest.mark.parametrize("case_id", SCENARIO.params("body_"))
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)


class DescribeRewriteSets:
    @pytest.mark.parametrize("case_id", SCENARIO.params("set_"))
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)
