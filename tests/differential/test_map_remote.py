"""Map Remote comparado com o Charles: o que a origem recebe depois do mapeamento."""

from dataclasses import dataclass, replace

import pytest

from alfandega.core.location import Location
from alfandega.core.settings import MapRemote, RemoteMap, Settings

from .harness import (
    Call,
    Case,
    Env,
    Lab,
    Scenario,
    View,
    assert_same,
    observable,
    requires_charles,
)


@dataclass(frozen=True)
class MapCase:
    """Mapeamentos de um caso. {case} vira o id; {port_a} e {port_b}, as portas das origens."""

    id: str
    maps: tuple[RemoteMap, ...]
    calls: tuple[Call, ...]
    view: View = observable


def to_b(path: str = "", query: str = "", protocol: str = "http") -> Location:
    return Location(protocol, "127.0.0.1", "{port_b}", path, query)


def under(path: str, query: str = "") -> Location:
    return Location(path="/{case}" + path, query=query)


def from_path(source: str, destination: Location, **fields: bool) -> RemoteMap:
    return RemoteMap(under(source), destination, **fields)


def get(url: str, *headers: tuple[str, str]) -> Call:
    return Call(url, headers=headers)


CASES = (
    MapCase(
        "host_only",
        (RemoteMap(Location(host="map-host.localhost"), to_b(protocol="")),),
        (get("http://map-host.localhost:{port_a}/some/path?q=1"),),
    ),
    MapCase(
        "host_wildcard",
        (RemoteMap(Location(host="*.map-wild.localhost"), to_b()),),
        (
            get("http://api.map-wild.localhost:{port_a}/x"),
            get("http://map-wild.localhost:{port_a}/x"),
        ),
    ),
    MapCase(
        "host_without_destination_port",
        (RemoteMap(Location(host="keep-port.localhost"), Location(host="127.0.0.1")),),
        (get("http://keep-port.localhost:{port_a}/x"),),
    ),
    MapCase(
        "protocol_without_destination_port",
        (from_path("/*", Location(protocol="http")),),
        (get("/x"),),
    ),
    MapCase(
        "port_only",
        (from_path("/*", Location(port="{port_b}")),),
        (get("http://port-only.localhost:{port_a}/{case}/x"),),
    ),
    MapCase(
        "directory_to_directory",
        (from_path("/api/*", to_b("/v2/")),),
        (
            get("/api/users/7?id=1"),
            get("/api/"),
            get("/api"),
            Call("/api/users", method="POST", body=b"name=x"),
        ),
    ),
    MapCase(
        "directory_to_directory_with_star",
        (from_path("/api/*", to_b("/v2/*")),),
        (get("/api/users/7?id=1"), get("/api/")),
    ),
    MapCase(
        "directory_to_path_without_trailing_slash",
        (from_path("/api/*", to_b("/v2")),),
        (get("/api/users/7?id=1"), get("/api/")),
    ),
    MapCase(
        "directory_without_star_to_directory",
        (from_path("/api/", to_b("/v2/")),),
        (get("/api/"), get("/api/users")),
    ),
    MapCase(
        "path_without_slash_or_star_to_directory",
        (from_path("/api", to_b("/v2/")),),
        (get("/api"), get("/api/users"), get("/apix"), get("/api?x=1")),
    ),
    MapCase(
        "directory_to_file",
        (from_path("/api/*", to_b("/fixed.json")),),
        (get("/api/users/7?id=1"),),
    ),
    MapCase(
        "file_to_file",
        (from_path("/old.json", to_b("/new.json")),),
        (get("/old.json"), get("/old.json?v=1"), get("/old.jsonx")),
    ),
    MapCase(
        "file_to_directory",
        (from_path("/old.json", to_b("/v2/")),),
        (get("/old.json?v=1"),),
    ),
    MapCase(
        "file_pattern_to_directory",
        (from_path("/*.php", to_b("/scripts/")),),
        (get("/index.php"), get("/sub/page.php?x=1"), get("/index.html")),
    ),
    MapCase(
        "file_pattern_to_file",
        (from_path("/*.php", to_b("/one.html")),),
        (get("/sub/page.php?x=1"),),
    ),
    MapCase(
        "wildcard_in_the_middle_to_directory",
        (from_path("/a/*/c", to_b("/z/")),),
        (get("/a/b/c"), get("/a/b/b2/c?x=1")),
    ),
    MapCase(
        "destination_without_path",
        (from_path("/keep/*", to_b()),),
        (get("/keep/a/b?x=1"),),
    ),
    MapCase(
        "destination_query_with_path",
        (from_path("/api/*", to_b("/v2/", "fixed=1")),),
        (get("/api/users?id=1"), get("/api/users")),
    ),
    MapCase(
        "destination_query_without_path",
        (from_path("/api/*", to_b(query="fixed=1")),),
        (get("/api/users?id=1"), get("/api/users")),
    ),
    MapCase(
        "source_query_pattern",
        (RemoteMap(under("/find", "id=*"), to_b("/found")),),
        (get("/find?id=5"), get("/find?other=1"), get("/find")),
    ),
    MapCase(
        "preserve_host_off",
        (from_path("/*", to_b()),),
        (get("http://keep-host.localhost:{port_a}/{case}/x"),),
    ),
    MapCase(
        "preserve_host_on",
        (from_path("/*", to_b(), preserve_host=True),),
        (get("http://keep-host.localhost:{port_a}/{case}/x"),),
    ),
    MapCase(
        "request_that_does_not_match",
        (from_path("/api/*", to_b("/v2/")),),
        (get("/other/users?id=1"),),
    ),
    MapCase(
        "two_mappings_for_the_same_source",
        (from_path("/api/*", to_b("/first/")), from_path("/api/*", to_b("/second/"))),
        (get("/api/x"),),
    ),
    MapCase(
        "disabled_mapping",
        (
            from_path("/api/*", to_b("/first/"), enabled=False),
            from_path("/api/*", to_b("/second/")),
        ),
        (get("/api/x"),),
    ),
    MapCase(
        "mapping_whose_result_matches_another_mapping",
        (
            from_path("/one/*", Location(path="/{case}/two/")),
            from_path("/two/*", to_b("/three/")),
        ),
        (get("/one/x"),),
    ),
)


def _bound(location: Location, case_id: str, env: Env) -> Location:
    return replace(
        location,
        port=location.port.format(port_a=env.port_a, port_b=env.port_b),
        path=location.path.replace("{case}", case_id),
    )


def _settings(env: Env) -> Settings:
    items = tuple(
        replace(
            item,
            source=_bound(item.source, case.id, env),
            destination=_bound(item.destination, case.id, env),
        )
        for case in CASES
        for item in case.maps
    )
    return Settings(map_remote=MapRemote(items=items))


def _url(url: str, case_id: str) -> str:
    absolute = f"http://{{a}}/{case_id}{url}" if url.startswith("/") else url
    return absolute.replace("{case}", case_id)


# O que o Charles faz vs o que o Alfândega faz, caso a caso (viram xfail estrito).
KNOWN_DIFFERENCES = {
    "directory_to_directory_with_star": (
        "Charles keeps the destination's * literally (/v2/*users/7); Alfândega strips "
        "it (/v2/users/7)"
    ),
}

SCENARIO = Scenario(
    "map-remote",
    _settings,
    tuple(
        Case(
            case.id,
            tuple(replace(call, url=_url(call.url, case.id)) for call in case.calls),
            view=case.view,
        )
        for case in CASES
    ),
).differing(KNOWN_DIFFERENCES)

pytestmark = [pytest.mark.charles, requires_charles]


class DescribeMapRemote:
    def test_runs_with_the_tool_active_in_charles(self, lab: Lab) -> None:
        exchange = lab.run(SCENARIO)["directory_to_directory"].charles[0]
        assert (exchange.seen[0].origin, exchange.seen[0].path) == ("b", "/v2/users/7?id=1")

    @pytest.mark.parametrize("case_id", SCENARIO.params())
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)
