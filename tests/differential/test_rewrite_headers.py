"""Rewrite, regras de cabeçalho (Add/Modify/Remove Header), comparadas com o Charles."""

import pytest

from .harness import Call, Lab, Reply, assert_same, requires_charles
from .rewrite_cases import RuleCase, get, on_response, rewrite_scenario, rule

TAG = ("X-Tag", "alpha beta alpha")
OTHER = ("X-Other", "gamma")
TAGGED = get("/x", TAG, OTHER)
PLAIN = get("/x", OTHER)

ADD = (
    RuleCase(
        "add_header_that_is_absent",
        (rule("Add Header", new_name="X-New", new_value="1"),),
        (PLAIN,),
    ),
    RuleCase(
        "add_header_that_already_exists",
        (rule("Add Header", new_name="X-Tag", new_value="added"),),
        (TAGGED,),
    ),
    RuleCase(
        "add_header_that_already_exists_in_other_case",
        (rule("Add Header", new_name="x-tag", new_value="added"),),
        (TAGGED,),
    ),
    RuleCase(
        "add_header_with_match_name",
        (rule("Add Header", match_name="X-Tag", new_name="X-New", new_value="1"),),
        (TAGGED, PLAIN),
    ),
    RuleCase(
        "add_header_with_match_value_only",
        (rule("Add Header", match_value="beta", new_name="X-New", new_value="1"),),
        (TAGGED, PLAIN),
    ),
    RuleCase(
        "add_header_with_match_name_and_value",
        (
            rule(
                "Add Header",
                match_name="X-Tag",
                match_value="beta",
                new_name="X-New",
                new_value="1",
            ),
        ),
        (TAGGED, get("/x", ("X-Tag", "delta"))),
    ),
    RuleCase(
        "add_header_with_regex_groups_in_new_value",
        (
            rule(
                "Add Header",
                match_name="X-Tag",
                match_value="(\\w+) beta",
                match_value_regex=True,
                new_name="X-New",
                new_value="got-$1",
            ),
        ),
        (TAGGED,),
    ),
    RuleCase(
        "add_header_with_regex_name_matching_two_headers",
        (
            rule(
                "Add Header",
                match_name="X-(Tag|Other)",
                match_name_regex=True,
                new_name="X-New",
                new_value="1",
            ),
        ),
        (TAGGED,),
    ),
    RuleCase(
        "add_header_with_match_name_and_blank_value",
        (rule("Add Header", match_name="X-Tag", new_name="X-Copy"),),
        (TAGGED,),
    ),
    RuleCase(
        "add_header_with_blank_value",
        (rule("Add Header", new_name="X-New"),),
        (PLAIN,),
    ),
    RuleCase(
        "add_header_with_blank_name",
        (rule("Add Header", new_value="orphan"),),
        (PLAIN,),
    ),
    RuleCase(
        "add_header_on_response",
        (on_response("Add Header", new_name="X-New", new_value="1"),),
        (PLAIN,),
    ),
    RuleCase(
        "add_header_on_response_that_already_exists",
        (on_response("Add Header", new_name="Content-Type", new_value="text/plain"),),
        (PLAIN,),
    ),
    RuleCase(
        "add_header_with_no_phase_checked",
        (rule("Add Header", on_request=False, new_name="X-New", new_value="1"),),
        (PLAIN,),
    ),
    RuleCase(
        "add_header_on_both_phases",
        (rule("Add Header", on_response=True, new_name="X-New", new_value="1"),),
        (PLAIN,),
    ),
)

MODIFY = (
    RuleCase(
        "modify_header_whole_value",
        (rule("Modify Header", match_name="X-Tag", new_value="new"),),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_that_is_absent",
        (rule("Modify Header", match_name="X-Tag", new_value="new"),),
        (PLAIN,),
    ),
    RuleCase(
        "modify_header_name_matches_value_does_not",
        (rule("Modify Header", match_name="X-Tag", match_value="zzz", new_value="new"),),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_replaces_all_occurrences",
        (rule("Modify Header", match_name="X-Tag", match_value="alpha", new_value="A"),),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_replaces_first_occurrence",
        (
            rule(
                "Modify Header",
                match_name="X-Tag",
                match_value="alpha",
                new_value="A",
                replace_all=False,
            ),
        ),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_whole_value_match_with_partial_text",
        (
            rule(
                "Modify Header",
                match_name="X-Tag",
                match_value="alpha",
                match_whole_value=True,
                new_value="A",
            ),
        ),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_whole_value_match_with_full_text",
        (
            rule(
                "Modify Header",
                match_name="X-Tag",
                match_value="alpha beta alpha",
                match_whole_value=True,
                new_value="A",
            ),
        ),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_value_ignoring_case",
        (rule("Modify Header", match_name="X-Tag", match_value="ALPHA", new_value="A"),),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_value_case_sensitive",
        (
            rule(
                "Modify Header",
                match_name="X-Tag",
                match_value="ALPHA",
                case_sensitive=True,
                new_value="A",
            ),
        ),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_name_in_other_case_ignoring_case",
        (rule("Modify Header", match_name="x-tag", new_value="new"),),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_name_in_other_case_case_sensitive",
        (rule("Modify Header", match_name="x-tag", case_sensitive=True, new_value="new"),),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_regex_groups_replace_all",
        (
            rule(
                "Modify Header",
                match_name="X-Tag",
                match_value="(\\w)(\\w+)",
                match_value_regex=True,
                new_value="$2$1",
            ),
        ),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_regex_groups_replace_first",
        (
            rule(
                "Modify Header",
                match_name="X-Tag",
                match_value="(\\w)(\\w+)",
                match_value_regex=True,
                new_value="$2$1",
                replace_all=False,
            ),
        ),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_regex_whole_value",
        (
            rule(
                "Modify Header",
                match_name="X-Tag",
                match_value="alpha (\\w+)",
                match_value_regex=True,
                match_whole_value=True,
                new_value="$1",
            ),
        ),
        (TAGGED, get("/x", ("X-Tag", "alpha beta"))),
    ),
    RuleCase(
        "modify_header_regex_anchors",
        (
            rule(
                "Modify Header",
                match_name="X-Tag",
                match_value="^alpha",
                match_value_regex=True,
                new_value="A",
            ),
        ),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_literal_with_regex_metacharacters",
        (rule("Modify Header", match_name="X-Tag", match_value="a.c", new_value="$1\\1"),),
        (get("/x", ("X-Tag", "abc a.c")),),
    ),
    RuleCase(
        "modify_header_regex_name",
        (
            rule(
                "Modify Header",
                match_name="X-(Tag|Other)",
                match_name_regex=True,
                new_value="new",
            ),
        ),
        (get("/x", TAG, OTHER, ("X-Keep", "kept")),),
    ),
    RuleCase(
        "modify_header_regex_name_partial",
        (rule("Modify Header", match_name="Tag", match_name_regex=True, new_value="new"),),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_renames_and_sets_value",
        (rule("Modify Header", match_name="X-Tag", new_name="X-Renamed", new_value="new"),),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_renames_with_blank_new_value",
        (rule("Modify Header", match_name="X-Tag", new_name="X-Renamed"),),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_renames_when_value_does_not_match",
        (
            rule(
                "Modify Header",
                match_name="X-Tag",
                match_value="zzz",
                new_name="X-Renamed",
                new_value="new",
            ),
        ),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_blank_new_value_with_match_value",
        (rule("Modify Header", match_name="X-Tag", match_value="alpha "),),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_blank_new_name_and_value",
        (rule("Modify Header", match_name="X-Tag"),),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_by_value_only",
        (rule("Modify Header", match_value="gamma", new_value="G"),),
        (TAGGED,),
    ),
    RuleCase(
        "modify_header_repeated_lines",
        (rule("Modify Header", match_name="X-Dup", match_value="one", new_value="1"),),
        (get("/x", ("X-Dup", "one"), ("X-Dup", "two"), ("X-Dup", "one more")),),
    ),
    RuleCase(
        "modify_header_on_response",
        (
            on_response(
                "Modify Header", match_name="Content-Type", match_value="json", new_value="xml"
            ),
        ),
        (PLAIN,),
    ),
    RuleCase(
        "modify_header_request_rule_ignores_response",
        (rule("Modify Header", match_name="ETag", new_value="changed"),),
        (get("/x", ("ETag", "from-client")),),
    ),
)

REMOVE = (
    RuleCase(
        "remove_header_by_name",
        (rule("Remove Header", match_name="X-Tag"),),
        (TAGGED,),
    ),
    RuleCase(
        "remove_header_by_name_in_other_case",
        (rule("Remove Header", match_name="x-tag", case_sensitive=True),),
        (TAGGED,),
    ),
    RuleCase(
        "remove_header_by_name_and_value",
        (rule("Remove Header", match_name="X-Tag", match_value="beta"),),
        (TAGGED, get("/x", ("X-Tag", "delta"))),
    ),
    RuleCase(
        "remove_header_by_name_and_whole_value",
        (rule("Remove Header", match_name="X-Tag", match_value="beta", match_whole_value=True),),
        (TAGGED, get("/x", ("X-Tag", "beta"))),
    ),
    RuleCase(
        "remove_header_by_value_only",
        (rule("Remove Header", match_value="gamma"),),
        (TAGGED,),
    ),
    RuleCase(
        "remove_header_by_regex_name",
        (rule("Remove Header", match_name="X-.*", match_name_regex=True),),
        (TAGGED,),
    ),
    RuleCase(
        "remove_header_by_regex_name_matching_one_header",
        (rule("Remove Header", match_name="X-T.*", match_name_regex=True),),
        (TAGGED,),
    ),
    RuleCase(
        "remove_header_repeated_lines_on_response",
        (on_response("Remove Header", match_name="Set-Cookie"),),
        (
            Call(
                "/x",
                reply=Reply(
                    headers=(("Set-Cookie", "a=1"), ("X-Keep", "kept"), ("Set-Cookie", "b=2"))
                ),
            ),
        ),
    ),
    RuleCase(
        "remove_header_repeated_lines",
        (rule("Remove Header", match_name="X-Dup"),),
        (get("/x", ("X-Dup", "one"), ("X-Dup", "two")),),
    ),
    RuleCase(
        "remove_header_ignores_new_name_and_value",
        (rule("Remove Header", match_name="X-Tag", new_name="X-New", new_value="1"),),
        (TAGGED,),
    ),
    RuleCase(
        "remove_header_on_response",
        (on_response("Remove Header", match_name="ETag"),),
        (PLAIN,),
    ),
    RuleCase(
        "remove_header_on_response_by_value",
        (on_response("Remove Header", match_value="sessao"),),
        (Call("/x", reply=Reply(headers=(("Set-Cookie", "sessao=1"), ("X-Keep", "kept")))),),
    ),
)

# O que o Charles faz vs o que o Alfândega faz, caso a caso (viram xfail estrito).
KNOWN_DIFFERENCES = {
    "add_header_with_blank_name": (
        "Charles drops the connection (NullPointerException in its Rewrite tool); "
        "Alfândega forwards the request without the header"
    ),
    "modify_header_by_value_only": (
        "Charles drops the connection (NullPointerException in its Rewrite tool) when "
        "both the match name and the new name are blank; Alfândega rewrites every "
        "header whose value matches"
    ),
    "remove_header_by_regex_name": (
        "Charles drops the connection (IndexOutOfBoundsException in its Rewrite tool) "
        "when the rule matches two headers; Alfândega removes both"
    ),
    "remove_header_repeated_lines": (
        "Charles drops the connection (IndexOutOfBoundsException in its Rewrite tool) "
        "when the rule matches two header lines; Alfândega removes both"
    ),
    "remove_header_repeated_lines_on_response": (
        "Charles removes the first Set-Cookie and then Content-Length instead of the "
        "second Set-Cookie (stale index); Alfândega removes both Set-Cookie lines"
    ),
}

SCENARIO = rewrite_scenario("rewrite-headers", ADD + MODIFY + REMOVE).differing(KNOWN_DIFFERENCES)

pytestmark = [pytest.mark.charles, requires_charles]


class DescribeRewriteAddHeader:
    def test_runs_with_the_tool_active_in_charles(self, lab: Lab) -> None:
        (exchange,) = lab.run(SCENARIO)["add_header_that_is_absent"].charles
        assert ("X-New", "1") in exchange.seen[0].headers

    @pytest.mark.parametrize("case_id", SCENARIO.params("add_header"))
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)


class DescribeRewriteModifyHeader:
    @pytest.mark.parametrize("case_id", SCENARIO.params("modify_header"))
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)


class DescribeRewriteRemoveHeader:
    @pytest.mark.parametrize("case_id", SCENARIO.params("remove_header"))
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)
