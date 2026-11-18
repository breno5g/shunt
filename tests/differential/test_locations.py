"""Regras de casamento de Location comparadas com o Charles.

Cada caso é um conjunto de Rewrite restrito a uma Location, que marca a requisição com
um cabeçalho só seu. Compara-se, sonda a sonda, se a origem recebeu a marca.
"""

from dataclasses import dataclass

import pytest

from alfandega.core.location import Location
from alfandega.core.settings import Rewrite, RewriteRule, RewriteSet, Settings

from .harness import Call, Case, Env, Lab, Scenario, assert_same, request_header, requires_charles


@dataclass(frozen=True)
class Probe:
    """Uma Location (ou nenhuma) e as URLs sondadas; {port_a} vale na porta e nas URLs."""

    id: str
    locations: tuple[Location, ...]
    urls: tuple[str, ...]


def at(host: str, *paths: str) -> tuple[str, ...]:
    return tuple(f"http://{host}:{{port_a}}{path}" for path in paths)


def hosts(*names: str) -> tuple[str, ...]:
    return tuple(f"http://{name}:{{port_a}}/x" for name in names)


def paths(*values: str) -> tuple[str, ...]:
    return tuple("http://{a}" + value for value in values)


def path(pattern: str, query: str = "") -> tuple[Location, ...]:
    return (Location(path=pattern, query=query),)


PROBES = (
    Probe("blank_location", (Location(),), paths("/anything?x=1")),
    Probe("no_location_at_all", (), paths("/anything?x=1")),
    Probe(
        "host_exact",
        (Location(host="exact.loc.localhost"),),
        hosts("exact.loc.localhost", "other.loc.localhost", "sub.exact.loc.localhost"),
    ),
    Probe(
        "host_pattern_in_other_case",
        (Location(host="MiXed.loc.localhost"),),
        hosts("mixed.loc.localhost", "MIXED.LOC.LOCALHOST"),
    ),
    Probe(
        "host_star_prefix",
        (Location(host="*.star.localhost"),),
        hosts("a.star.localhost", "a.b.star.localhost", "star.localhost", "xstar.localhost"),
    ),
    Probe(
        "host_star_in_the_middle",
        (Location(host="a*z.mid.localhost"),),
        hosts("abcz.mid.localhost", "a.b.z.mid.localhost", "az.mid.localhost", "ab.mid.localhost"),
    ),
    Probe(
        "host_question_mark",
        (Location(host="h?st.mark.localhost"),),
        hosts("host.mark.localhost", "hst.mark.localhost", "hoost.mark.localhost"),
    ),
    Probe(
        "host_as_ip_pattern",
        (Location(host="127.0.0.*"),),
        (*paths("/x"), *hosts("localhost")),
    ),
    Probe("port_blank", (Location(host="port.localhost"),), hosts("port.localhost")),
    Probe(
        "port_explicit",
        (Location(host="port.localhost", port="{port_a}"),),
        hosts("port.localhost"),
    ),
    Probe("port_different", (Location(host="port.localhost", port="1"),), hosts("port.localhost")),
    Probe("port_wildcard", (Location(host="port.localhost", port="*"),), hosts("port.localhost")),
    Probe("protocol_http", (Location(protocol="http", path="/proto/*"),), paths("/proto/x")),
    Probe("protocol_https", (Location(protocol="https", path="/proto/*"),), paths("/proto/x")),
    Probe(
        "path_without_wildcard",
        path("/exact"),
        paths("/exact", "/exact?x=1", "/exact/", "/exact/sub", "/exactly", "/pre/exact"),
    ),
    Probe(
        "path_directory_without_wildcard",
        path("/dir/"),
        paths("/dir/", "/dir/x", "/dir"),
    ),
    Probe(
        "path_directory_with_wildcard",
        path("/dir/*"),
        paths("/dir/x", "/dir/a/b?x=1", "/dir/", "/dir", "/dirx"),
    ),
    Probe(
        "path_prefix_wildcard_without_slash",
        path("/pre*"),
        paths("/prefix", "/pre", "/pre/x", "/pr"),
    ),
    Probe(
        "path_question_mark",
        path("/file?.txt"),
        paths("/file1.txt", "/file.txt", "/file12.txt"),
    ),
    Probe(
        "path_wildcard_in_the_middle",
        path("/a/*/c"),
        paths("/a/b/c", "/a/b/d/c", "/a/c", "/a//c"),
    ),
    Probe("path_wildcard_only", path("*"), paths("/", "/any/thing")),
    Probe("path_without_leading_slash", path("nolead/*"), paths("/nolead/x", "/x/nolead/x")),
    Probe("path_in_other_case", path("/Case/*"), paths("/case/x", "/Case/x", "/CASE/x")),
    Probe(
        "path_pattern_with_space",
        path("/sp ace/*"),
        paths("/sp%20ace/x"),
    ),
    Probe(
        "path_pattern_percent_encoded",
        path("/sp%20ace/*"),
        paths("/sp%20ace/x"),
    ),
    Probe(
        "query_without_wildcard",
        path("/query", "id=1"),
        paths("/query?id=1", "/query?id=1&x=2", "/query?x=2&id=1", "/query?id=12", "/query"),
    ),
    Probe(
        "query_text_inside_other_parameters",
        path("/query", "id=1"),
        paths("/query?xid=1", "/query?rid=12", "/query?a=id=1"),
    ),
    Probe(
        "query_text_spanning_two_parameters",
        path("/query", "d=1&x"),
        paths("/query?id=1&x=2", "/query?x=2&id=1"),
    ),
    Probe(
        "query_with_wildcard",
        path("/query", "id=*"),
        paths("/query?id=5", "/query?id=", "/query?id=5&x=2", "/query?x=2&id=5", "/query?x=1"),
    ),
    Probe(
        "query_wildcard_on_both_sides",
        path("/query", "*id=5*"),
        paths("/query?x=2&id=5&y=3", "/query?id=5", "/query?id=6"),
    ),
    Probe("query_in_other_case", path("/query", "ID=1"), paths("/query?id=1", "/query?ID=1")),
    Probe("query_blank", path("/query"), paths("/query?id=1", "/query")),
)


def _header(index: int) -> str:
    return f"x-hit-{index}"


def _settings(env: Env) -> Settings:
    sets = tuple(
        RewriteSet(
            name=probe.id,
            locations=tuple(
                Location(
                    item.protocol,
                    item.host,
                    item.port.format(port_a=env.port_a),
                    item.path,
                    item.query,
                )
                for item in probe.locations
            ),
            rules=(RewriteRule(kind="Add Header", new_name=_header(index), new_value="1"),),
        )
        for index, probe in enumerate(PROBES)
    )
    return Settings(rewrite=Rewrite(sets=sets))


# O que o Charles faz vs o que o Alfândega faz, caso a caso (viram xfail estrito).
KNOWN_DIFFERENCES = {}

SCENARIO = Scenario(
    "locations",
    _settings,
    tuple(
        Case(
            probe.id,
            tuple(Call(url) for url in probe.urls),
            view=request_header(_header(index)),
        )
        for index, probe in enumerate(PROBES)
    ),
).differing(KNOWN_DIFFERENCES)

pytestmark = [pytest.mark.charles, requires_charles]


class DescribeLocationMatching:
    def test_runs_with_the_tool_active_in_charles(self, lab: Lab) -> None:
        exchange = lab.run(SCENARIO)["host_exact"].charles[0]
        assert any(name.lower().startswith("x-hit-") for name, _ in exchange.seen[0].headers)

    @pytest.mark.parametrize("case_id", SCENARIO.params())
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)
