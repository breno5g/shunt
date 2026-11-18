"""Block List e Allow List comparadas com o Charles, nas duas ações (403 e derrubar)."""

import pytest

from alfandega.core.location import Location
from alfandega.core.settings import HostFilter, Settings

from .harness import Call, Case, Lab, Scenario, assert_same, observable, requires_charles, routing

BLOCKED = (
    Location(host="*.blocked.localhost"),
    Location(path="/ads/*"),
    Location(path="/exact"),
    Location(host="half.localhost", path="/private/*"),
    Location(path="/search", query="block=1"),
)
ALLOWED = (Location(host="allowed.localhost"), Location(path="/ok/*"))


def get(*urls: str) -> tuple[Call, ...]:
    return tuple(Call(url if url.startswith("http") else "http://{a}" + url) for url in urls)


def block_cases(prefix: str) -> tuple[Case, ...]:
    return (
        Case(
            f"{prefix}_wildcard_host",
            get(
                "http://api.blocked.localhost:{port_a}/x",
                "http://a.b.blocked.localhost:{port_a}/x",
                "http://blocked.localhost:{port_a}/x",
                "http://free.localhost:{port_a}/x",
            ),
            view=routing,
        ),
        Case(
            f"{prefix}_path_with_wildcard",
            get("/ads/banner.js", "/ads/", "/ads", "/adsx", "/app/ads/banner.js"),
            view=routing,
        ),
        Case(
            f"{prefix}_path_without_wildcard",
            get("/exact", "/exact?x=1", "/exact/more", "/exactly"),
            view=routing,
        ),
        Case(
            f"{prefix}_host_and_path",
            get(
                "http://half.localhost:{port_a}/private/a",
                "http://half.localhost:{port_a}/public/a",
                "http://other.localhost:{port_a}/private/a",
            ),
            view=routing,
        ),
        Case(
            f"{prefix}_query",
            get("/search?block=1", "/search?block=2", "/search"),
            view=routing,
        ),
        Case(
            f"{prefix}_post", (Call("http://{a}/ads/x", method="POST", body=b"a=1"),), view=routing
        ),
        Case(f"{prefix}_response_seen_by_the_client", get("/ads/x"), view=observable),
    )


def allow_cases(prefix: str) -> tuple[Case, ...]:
    return (
        Case(
            f"{prefix}_host",
            get(
                "http://allowed.localhost:{port_a}/x",
                "http://other.localhost:{port_a}/x",
                "http://sub.allowed.localhost:{port_a}/x",
            ),
            view=routing,
        ),
        Case(f"{prefix}_path", get("/ok/x", "/ok", "/other/x"), view=routing),
        Case(
            f"{prefix}_request_also_on_the_block_list",
            get("/ok/ads/x", "http://allowed.localhost:{port_a}/ads/x"),
            view=routing,
        ),
        Case(f"{prefix}_response_seen_by_the_client", get("/other/x"), view=observable),
    )


def block_scenario(name: str, drop: bool) -> Scenario:
    settings = Settings(block_list=HostFilter(True, drop, BLOCKED))
    return Scenario(name, lambda _env: settings, block_cases(name.replace("-", "_")))


def allow_scenario(name: str, drop: bool) -> Scenario:
    settings = Settings(
        allow_list=HostFilter(True, drop, ALLOWED),
        block_list=HostFilter(True, drop, (Location(path="*/ads/*"),)),
    )
    return Scenario(name, lambda _env: settings, allow_cases(name.replace("-", "_")))


# O que o Charles faz vs o que o Alfândega faz (vira xfail estrito).
FORBIDDEN_PAGE = (
    "Charles answers with its HTML 'Charles Error Report' page "
    "(text/html;charset=ISO-8859-1, Cache-Control: "
    "must-revalidate,no-cache,no-store); Alfândega with text/plain 'Bloqueado pelo "
    "Alfândega'"
)

BLOCK_403 = block_scenario("block-403", drop=False).differing(
    {"block_403_response_seen_by_the_client": FORBIDDEN_PAGE}
)
BLOCK_DROP = block_scenario("block-drop", drop=True)
ALLOW_403 = allow_scenario("allow-403", drop=False).differing(
    {"allow_403_response_seen_by_the_client": FORBIDDEN_PAGE}
)
ALLOW_DROP = allow_scenario("allow-drop", drop=True)

pytestmark = [pytest.mark.charles, requires_charles]


class DescribeBlockList:
    def test_runs_with_the_tool_active_in_charles(self, lab: Lab) -> None:
        answered = lab.run(BLOCK_403)["block_403_response_seen_by_the_client"].charles[0]
        dropped = lab.run(BLOCK_DROP)["block_drop_response_seen_by_the_client"].charles[0]
        assert (answered.seen, answered.got.status) == ((), 403)
        assert (dropped.seen, bool(dropped.got.dropped)) == ((), True)

    @pytest.mark.parametrize("case_id", BLOCK_403.params())
    def test_matches_charles_answering_403(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, BLOCK_403, case_id)

    @pytest.mark.parametrize("case_id", BLOCK_DROP.params())
    def test_matches_charles_dropping_the_connection(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, BLOCK_DROP, case_id)


class DescribeAllowList:
    def test_runs_with_the_tool_active_in_charles(self, lab: Lab) -> None:
        answered = lab.run(ALLOW_403)["allow_403_response_seen_by_the_client"].charles[0]
        assert (answered.seen, answered.got.status) == ((), 403)

    @pytest.mark.parametrize("case_id", ALLOW_403.params())
    def test_matches_charles_answering_403(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, ALLOW_403, case_id)

    @pytest.mark.parametrize("case_id", ALLOW_DROP.params())
    def test_matches_charles_dropping_the_connection(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, ALLOW_DROP, case_id)
