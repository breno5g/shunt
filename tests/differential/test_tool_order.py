"""Ordem entre as ferramentas quando duas valem para a mesma requisição, como no Charles."""

import pytest

from alfandega.core.location import Location
from alfandega.core.settings import (
    HostFilter,
    LocalMap,
    MapLocal,
    MapRemote,
    RemoteMap,
    Rewrite,
    RewriteRule,
    RewriteSet,
    Settings,
)

from .harness import (
    Call,
    Case,
    Env,
    Lab,
    Scenario,
    assert_same,
    ignoring,
    requires_charles,
    routing,
)

served = ignoring("x-charles-map-local", "x-alfandega-map-local")


def marking(path: str, name: str) -> RewriteSet:
    """Conjunto que marca requisição (X-Req-<name>) e resposta (X-Resp-<name>) em `path`."""
    return RewriteSet(
        name=name,
        locations=(Location(path=path),),
        rules=(
            RewriteRule(kind="Add Header", new_name=f"X-Req-{name}", new_value="1"),
            RewriteRule(
                kind="Add Header",
                on_request=False,
                on_response=True,
                new_name=f"X-Resp-{name}",
                new_value="1",
            ),
        ),
    )


def _settings(env: Env) -> Settings:
    public = str(env.files / "public")
    to_b = Location("http", "127.0.0.1", str(env.port_b), "/dest/")
    return Settings(
        map_remote=MapRemote(
            items=(
                RemoteMap(Location(path="/mapped/*"), to_b),
                RemoteMap(Location(path="/both/*"), to_b),
            )
        ),
        map_local=MapLocal(
            items=(
                LocalMap(Location(path="/local/*"), public),
                LocalMap(Location(path="/both/*"), public),
                LocalMap(Location(path="/blocked/*"), public),
            )
        ),
        block_list=HostFilter(True, False, (Location(path="/blocked/*"),)),
        rewrite=Rewrite(
            sets=(
                marking("/mapped/*", "Source"),
                marking("/dest/*", "Dest"),
                marking("/local/*", "Local"),
                RewriteSet(
                    name="rename",
                    locations=(Location(path="/renamed/*"),),
                    rules=(
                        RewriteRule(kind="Path", match_value="/renamed/", new_value="/mapped/"),
                    ),
                ),
            )
        ),
    )


# O que o Charles faz vs o que o Alfândega faz, caso a caso (viram xfail estrito).
KNOWN_DIFFERENCES = {}

SCENARIO = Scenario(
    "tool-order",
    _settings,
    (
        Case("rewrite_sets_at_map_remote_source_and_destination", (Call("http://{a}/mapped/x"),)),
        Case("rewrite_path_into_a_map_remote_source", (Call("http://{a}/renamed/x"),)),
        Case("rewrite_on_map_local_response", (Call("http://{a}/local/app.json"),), view=served),
        Case("map_local_and_map_remote_together", (Call("http://{a}/both/app.json"),), view=served),
        Case(
            "block_list_and_map_local_together",
            (Call("http://{a}/blocked/app.json"),),
            view=routing,
        ),
    ),
    (("public/app.json", b'{"local":true}'),),
).differing(KNOWN_DIFFERENCES)

pytestmark = [pytest.mark.charles, requires_charles]


class DescribeToolOrder:
    def test_runs_with_the_tools_active_in_charles(self, lab: Lab) -> None:
        exchange = lab.run(SCENARIO)["rewrite_sets_at_map_remote_source_and_destination"].charles[0]
        assert [seen.origin for seen in exchange.seen] == ["b"]

    @pytest.mark.parametrize("case_id", SCENARIO.params())
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)
