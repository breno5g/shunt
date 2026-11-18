"""Rewrite, regras de URL (Host, Path, URL e Query Param), comparadas com o Charles."""

import pytest

from .harness import Lab, assert_same, requires_charles, without_host_port
from .rewrite_cases import RuleCase, get, on_response, rewrite_scenario, rule

BY_NAME = get("http://one.localhost:{port_a}/{case}/x")
NESTED = get("/alpha/alpha?q=alpha")
QUERY = get("/x?debug=0&name=alpha&name=beta")

HOST = (
    RuleCase(
        "host_header_keeps_the_port_after_host_rule",
        (rule("Host", match_value="one", new_value="two"),),
        (BY_NAME,),
    ),
    RuleCase(
        "host_literal_replace",
        (rule("Host", match_value="one.localhost", new_value="two.localhost"),),
        (BY_NAME,),
        view=without_host_port,
    ),
    RuleCase(
        "host_partial_replace",
        (rule("Host", match_value="one", new_value="two"),),
        (BY_NAME,),
        view=without_host_port,
    ),
    RuleCase(
        "host_blank_match_replaces_whole_host",
        (rule("Host", new_value="two.localhost"),),
        (BY_NAME,),
        view=without_host_port,
    ),
    RuleCase(
        "host_regex_groups",
        (
            rule(
                "Host",
                match_value="(\\w+)\\.localhost",
                match_value_regex=True,
                new_value="$1-b.localhost",
            ),
        ),
        (BY_NAME,),
        view=without_host_port,
    ),
    RuleCase(
        "host_whole_value_match_without_port",
        (
            rule(
                "Host",
                match_value="one.localhost",
                match_whole_value=True,
                new_value="two.localhost",
            ),
        ),
        (BY_NAME,),
        view=without_host_port,
    ),
    RuleCase(
        "host_match_text_including_port",
        (
            rule(
                "Host",
                match_value="localhost:(\\d+)",
                match_value_regex=True,
                new_value="localhost.localdomain:$1",
            ),
        ),
        (BY_NAME,),
        view=without_host_port,
    ),
    RuleCase(
        "host_new_value_with_port",
        (rule("Host", new_value="127.0.0.1:{port_b}"),),
        (BY_NAME,),
        view=without_host_port,
    ),
    RuleCase(
        "host_case_sensitive",
        (rule("Host", match_value="ONE", case_sensitive=True, new_value="two"),),
        (BY_NAME,),
        view=without_host_port,
    ),
    RuleCase(
        "host_blank_new_value",
        (rule("Host", match_value="one."),),
        (BY_NAME,),
        view=without_host_port,
    ),
    RuleCase(
        "host_rule_on_response_only",
        (on_response("Host", match_value="one", new_value="two"),),
        (BY_NAME,),
        view=without_host_port,
    ),
    RuleCase(
        "host_rule_with_no_phase_checked",
        (rule("Host", on_request=False, match_value="one", new_value="two"),),
        (BY_NAME,),
        view=without_host_port,
    ),
)

PATH = (
    RuleCase(
        "path_literal_replace_all",
        (rule("Path", match_value="alpha", new_value="beta"),),
        (NESTED,),
    ),
    RuleCase(
        "path_literal_replace_first",
        (rule("Path", match_value="alpha", new_value="beta", replace_all=False),),
        (NESTED,),
    ),
    RuleCase(
        "path_regex_groups",
        (
            rule(
                "Path",
                match_value="alpha/(\\w+)",
                match_value_regex=True,
                new_value="$1/moved",
            ),
        ),
        (NESTED,),
    ),
    RuleCase(
        "path_whole_value_match",
        (
            rule(
                "Path",
                match_value="/{case}/alpha/alpha",
                match_whole_value=True,
                new_value="/{case}/done",
            ),
        ),
        (NESTED, get("/alpha/alpha"), get("/alpha/alpha/more")),
    ),
    RuleCase(
        "path_blank_match_replaces_whole_path",
        (rule("Path", new_value="/{case}/replaced"),),
        (NESTED,),
    ),
    RuleCase(
        "path_match_text_only_in_query",
        (rule("Path", match_value="q=alpha", new_value="q=beta"),),
        (NESTED,),
    ),
    RuleCase(
        "path_ignoring_case",
        (rule("Path", match_value="ALPHA", new_value="beta"),),
        (NESTED,),
    ),
    RuleCase(
        "path_case_sensitive",
        (rule("Path", match_value="ALPHA", case_sensitive=True, new_value="beta"),),
        (NESTED,),
    ),
    RuleCase(
        "path_blank_new_value",
        (rule("Path", match_value="/alpha"),),
        (NESTED,),
    ),
    RuleCase(
        "path_new_value_with_query",
        (rule("Path", match_value="alpha/alpha", new_value="beta?added=1"),),
        (NESTED, get("/alpha/alpha")),
    ),
    RuleCase(
        "path_new_value_without_leading_slash",
        (rule("Path", new_value="{case}/relative"),),
        (NESTED,),
    ),
    RuleCase(
        "path_percent_encoded_matched_decoded",
        (rule("Path", match_value="sp ace", new_value="joined"),),
        (get("/sp%20ace/x"),),
    ),
    RuleCase(
        "path_percent_encoded_matched_raw",
        (rule("Path", match_value="sp%20ace", new_value="joined"),),
        (get("/sp%20ace/x"),),
    ),
    RuleCase(
        "path_rule_on_response_only",
        (on_response("Path", match_value="alpha", new_value="beta"),),
        (NESTED,),
    ),
    RuleCase(
        "path_rule_with_no_phase_checked",
        (rule("Path", on_request=False, match_value="alpha", new_value="beta"),),
        (NESTED,),
    ),
    RuleCase(
        "path_regex_reveals_matched_text",
        (
            rule(
                "Path",
                match_value="^(.*)$",
                match_value_regex=True,
                new_value="/{case}/seen$1",
            ),
        ),
        (NESTED,),
    ),
)

URL = (
    RuleCase(
        "url_rule_keeps_the_port_in_host_header",
        (rule("URL", match_value="alpha", new_value="beta"),),
        (get("/alpha"),),
    ),
    RuleCase(
        "url_literal_replace_all",
        (rule("URL", match_value="alpha", new_value="beta"),),
        (NESTED,),
        view=without_host_port,
    ),
    RuleCase(
        "url_literal_replace_first",
        (rule("URL", match_value="alpha", new_value="beta", replace_all=False),),
        (NESTED,),
        view=without_host_port,
    ),
    RuleCase(
        "url_regex_groups_change_server",
        (
            rule(
                "URL",
                match_value="http://[^/]+/(.*)",
                match_value_regex=True,
                new_value="http://127.0.0.1:{port_b}/$1",
            ),
        ),
        (NESTED,),
        view=without_host_port,
    ),
    RuleCase(
        "url_whole_value_match",
        (
            rule(
                "URL",
                match_value="http://127.0.0.1:{port_a}/{case}/alpha/alpha?q=alpha",
                match_whole_value=True,
                new_value="http://127.0.0.1:{port_a}/{case}/done",
            ),
        ),
        (NESTED, get("/alpha/alpha?q=alpha&more=1")),
        view=without_host_port,
    ),
    RuleCase(
        "url_blank_match_replaces_whole_url",
        (rule("URL", new_value="http://127.0.0.1:{port_b}/{case}/other?z=1"),),
        (NESTED,),
        view=without_host_port,
    ),
    RuleCase(
        "url_blank_new_value",
        (rule("URL", match_value="/alpha"),),
        (NESTED,),
        view=without_host_port,
    ),
    RuleCase(
        "url_new_value_is_not_absolute",
        (rule("URL", new_value="/{case}/only-a-path"),),
        (NESTED,),
        view=without_host_port,
    ),
    RuleCase(
        "url_whole_value_match_without_query",
        (
            rule(
                "URL",
                match_value="http://127.0.0.1:{port_a}/{case}/alpha/alpha",
                match_whole_value=True,
                new_value="http://127.0.0.1:{port_a}/{case}/done",
            ),
        ),
        (NESTED, get("/alpha/alpha")),
        view=without_host_port,
    ),
    RuleCase(
        "url_regex_reveals_matched_text",
        (
            rule(
                "URL",
                match_value="^(.*)$",
                match_value_regex=True,
                new_value="http://127.0.0.1:{port_a}/{case}/seen?subject=$1",
            ),
        ),
        (NESTED,),
        view=without_host_port,
    ),
    RuleCase(
        "url_rule_with_no_phase_checked",
        (rule("URL", on_request=False, match_value="/alpha/alpha", new_value="/beta"),),
        (NESTED,),
        view=without_host_port,
    ),
    RuleCase(
        "url_match_on_host_name",
        (rule("URL", match_value="one.localhost", new_value="two.localhost"),),
        (BY_NAME,),
        view=without_host_port,
    ),
)

ADD_QUERY = (
    RuleCase(
        "add_query_param_that_is_absent",
        (rule("Add Query Param", new_name="mode", new_value="1"),),
        (QUERY,),
    ),
    RuleCase(
        "add_query_param_without_query_string",
        (rule("Add Query Param", new_name="mode", new_value="1"),),
        (get("/x"),),
    ),
    RuleCase(
        "add_query_param_that_already_exists",
        (rule("Add Query Param", new_name="debug", new_value="9"),),
        (QUERY,),
    ),
    RuleCase(
        "add_query_param_with_match_name",
        (rule("Add Query Param", match_name="debug", new_name="mode", new_value="1"),),
        (QUERY, get("/x?name=alpha")),
    ),
    RuleCase(
        "add_query_param_with_match_name_and_value",
        (
            rule(
                "Add Query Param",
                match_name="name",
                match_value="alp",
                new_name="mode",
                new_value="1",
            ),
        ),
        (QUERY, get("/x?name=beta")),
    ),
    RuleCase(
        "add_query_param_with_blank_value",
        (rule("Add Query Param", new_name="flag"),),
        (QUERY,),
    ),
    RuleCase(
        "add_query_param_with_reserved_characters",
        (rule("Add Query Param", new_name="mode", new_value="a/b:c&d=e"),),
        (QUERY,),
    ),
    RuleCase(
        "add_query_param_with_space",
        (rule("Add Query Param", new_name="mode", new_value="a b"),),
        (QUERY,),
    ),
    RuleCase(
        "add_query_param_with_percent_escape",
        (rule("Add Query Param", new_name="mode", new_value="a%20b"),),
        (QUERY,),
    ),
    RuleCase(
        "add_query_param_with_non_ascii",
        (rule("Add Query Param", new_name="mode", new_value="é"),),
        (QUERY,),
    ),
    RuleCase(
        "add_query_param_with_no_phase_checked",
        (rule("Add Query Param", on_request=False, new_name="mode", new_value="1"),),
        (QUERY,),
    ),
)

MODIFY_QUERY = (
    RuleCase(
        "modify_query_param_whole_value",
        (rule("Modify Query Param", match_name="debug", new_value="1"),),
        (QUERY,),
    ),
    RuleCase(
        "modify_query_param_that_is_absent",
        (rule("Modify Query Param", match_name="missing", new_value="1"),),
        (QUERY, get("/x")),
    ),
    RuleCase(
        "modify_query_param_name_matches_value_does_not",
        (rule("Modify Query Param", match_name="debug", match_value="9", new_value="1"),),
        (QUERY,),
    ),
    RuleCase(
        "modify_query_param_part_of_value",
        (rule("Modify Query Param", match_name="name", match_value="alp", new_value="ALP"),),
        (QUERY,),
    ),
    RuleCase(
        "modify_query_param_regex_groups",
        (
            rule(
                "Modify Query Param",
                match_name="name",
                match_value="(a)(lpha)",
                match_value_regex=True,
                new_value="$2$1",
            ),
        ),
        (QUERY,),
    ),
    RuleCase(
        "modify_query_param_renames_keeping_value",
        (rule("Modify Query Param", match_name="debug", new_name="verbose"),),
        (QUERY,),
    ),
    RuleCase(
        "modify_query_param_renames_and_sets_value",
        (rule("Modify Query Param", match_name="debug", new_name="verbose", new_value="1"),),
        (QUERY,),
    ),
    RuleCase(
        "modify_query_param_name_in_other_case_ignoring_case",
        (rule("Modify Query Param", match_name="DEBUG", new_value="1"),),
        (QUERY,),
    ),
    RuleCase(
        "modify_query_param_name_in_other_case_case_sensitive",
        (rule("Modify Query Param", match_name="DEBUG", case_sensitive=True, new_value="1"),),
        (QUERY,),
    ),
    RuleCase(
        "modify_query_param_repeated",
        (rule("Modify Query Param", match_name="name", new_value="same"),),
        (QUERY,),
    ),
    RuleCase(
        "modify_query_param_blank_new_value_with_match_value",
        (rule("Modify Query Param", match_name="name", match_value="alp"),),
        (QUERY,),
    ),
    RuleCase(
        "modify_query_param_with_no_phase_checked",
        (rule("Modify Query Param", on_request=False, match_name="debug", new_value="1"),),
        (QUERY,),
    ),
    RuleCase(
        "modify_query_param_by_value_only",
        (rule("Modify Query Param", match_value="beta", new_value="B"),),
        (QUERY,),
    ),
    RuleCase(
        "modify_query_param_keeps_encoding_of_the_others",
        (rule("Modify Query Param", match_name="debug", new_value="1"),),
        (get("/x?flag&e=&p=a%2Fb&s=a+b&u=%C3%A7&r=a/b:c&debug=0"),),
    ),
    RuleCase(
        "modify_query_param_matches_decoded_value",
        (rule("Modify Query Param", match_name="p", match_value="a/b", new_value="c"),),
        (get("/x?p=a%2Fb"),),
    ),
    RuleCase(
        "modify_query_param_matches_encoded_value",
        (rule("Modify Query Param", match_name="p", match_value="a%2Fb", new_value="c"),),
        (get("/x?p=a%2Fb"),),
    ),
    RuleCase(
        "modify_query_param_that_does_not_match_leaves_the_query_alone",
        (rule("Modify Query Param", match_name="missing", new_value="1"),),
        (get("/x?flag&s=a%20b"),),
    ),
)

REMOVE_QUERY = (
    RuleCase(
        "remove_query_param_by_name",
        (rule("Remove Query Param", match_name="debug"),),
        (QUERY,),
    ),
    RuleCase(
        "remove_query_param_that_is_the_only_one",
        (rule("Remove Query Param", match_name="debug"),),
        (get("/x?debug=0"),),
    ),
    RuleCase(
        "remove_query_param_by_name_and_value",
        (rule("Remove Query Param", match_name="name", match_value="alpha"),),
        (QUERY,),
    ),
    RuleCase(
        "remove_query_param_by_value_only",
        (rule("Remove Query Param", match_value="beta"),),
        (QUERY,),
    ),
    RuleCase(
        "remove_query_param_repeated",
        (rule("Remove Query Param", match_name="name"),),
        (QUERY, get("/x?name=alpha&name=beta&debug=0")),
    ),
    RuleCase(
        "remove_query_param_with_no_phase_checked",
        (rule("Remove Query Param", on_request=False, match_name="debug"),),
        (QUERY,),
    ),
    RuleCase(
        "remove_query_param_that_is_absent",
        (rule("Remove Query Param", match_name="missing"),),
        (QUERY,),
    ),
)

# O que o Charles faz vs o que o Alfândega faz, caso a caso (viram xfail estrito).
KNOWN_DIFFERENCES = {
    "host_header_keeps_the_port_after_host_rule": (
        "Charles sends Host without the port after a Host rule ('two.localhost'); "
        "Alfândega keeps the non-default port ('two.localhost:PORT')"
    ),
    "url_rule_keeps_the_port_in_host_header": (
        "Charles sends Host without the port after a URL rule ('127.0.0.1'); Alfândega "
        "keeps the non-default port ('127.0.0.1:PORT')"
    ),
    "modify_query_param_by_value_only": (
        "Charles drops the connection (NullPointerException in its Rewrite tool) when "
        "both the match name and the new name are blank; Alfândega rewrites every "
        "parameter whose value matches"
    ),
    "remove_query_param_repeated": (
        "Charles drops the connection (IndexOutOfBoundsException in its Rewrite tool) "
        "or removes the wrong parameter when two parameters match; Alfândega removes "
        "both"
    ),
}

SCENARIO = rewrite_scenario(
    "rewrite-urls", HOST + PATH + URL + ADD_QUERY + MODIFY_QUERY + REMOVE_QUERY
).differing(KNOWN_DIFFERENCES)

pytestmark = [pytest.mark.charles, requires_charles]


class DescribeRewriteHost:
    def test_runs_with_the_tool_active_in_charles(self, lab: Lab) -> None:
        (exchange,) = lab.run(SCENARIO)["path_literal_replace_all"].charles
        assert exchange.seen[0].path.startswith("/path_literal_replace_all/beta/beta")

    @pytest.mark.parametrize("case_id", SCENARIO.params("host_"))
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)


class DescribeRewritePath:
    @pytest.mark.parametrize("case_id", SCENARIO.params("path_"))
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)


class DescribeRewriteUrl:
    @pytest.mark.parametrize("case_id", SCENARIO.params("url_"))
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)


class DescribeRewriteAddQueryParam:
    @pytest.mark.parametrize("case_id", SCENARIO.params("add_query_param"))
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)


class DescribeRewriteModifyQueryParam:
    @pytest.mark.parametrize("case_id", SCENARIO.params("modify_query_param"))
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)


class DescribeRewriteRemoveQueryParam:
    @pytest.mark.parametrize("case_id", SCENARIO.params("remove_query_param"))
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)
