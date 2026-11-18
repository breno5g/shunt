"""Map Local comparado com o Charles: que arquivo responde e com que cabeçalhos."""

from dataclasses import dataclass, replace

import pytest

from alfandega.core.location import Location
from alfandega.core.settings import LocalMap, MapLocal, Settings

from .harness import (
    Call,
    Case,
    Env,
    Lab,
    Scenario,
    View,
    assert_same,
    ignoring,
    observable,
    requires_charles,
)

# O Charles marca toda resposta do Map Local com o caminho do arquivo servido; um caso
# próprio registra isso e os demais comparam o resto.
served = ignoring("x-charles-map-local", "x-alfandega-map-local")

FILES = (
    ("public/app.json", b'{"local":true}'),
    ("public/index.html", b"<h1>index</h1>"),
    ("public/page.htm", b"<h1>page</h1>"),
    ("public/style.css", b"body{}"),
    ("public/script.js", b"let a=1"),
    ("public/image.png", b"\x89PNG\r\n\x1a\n"),
    ("public/photo.jpg", b"\xff\xd8\xff"),
    ("public/icon.svg", b"<svg/>"),
    ("public/notes.txt", b"notes"),
    ("public/feed.xml", b"<feed/>"),
    ("public/data.qqq", b"unknown"),
    ("public/archive.tar.gz", b"\x1f\x8b"),
    ("public/noext", b"no extension"),
    ("public/empty.txt", b""),
    ("public/sp ace.txt", b"spaced"),
    ("public/sub/inner.txt", b"inner"),
    ("public/sub/index.html", b"<h1>sub</h1>"),
    ("secret.txt", b"outside the mapped folder"),
)


@dataclass(frozen=True)
class LocalCase:
    """Mapeamentos de um caso: {case} vira o id e `local_path` é relativo a Env.files."""

    id: str
    maps: tuple[LocalMap, ...]
    calls: tuple[Call, ...]
    view: View = served


def local(source: str, target: str = "public", **fields: bool) -> LocalMap:
    return LocalMap(Location(path="/{case}" + source), target, **fields)


def get(*urls: str) -> tuple[Call, ...]:
    return tuple(Call(url) for url in urls)


CASES = (
    LocalCase(
        "single_file",
        (local("/app.json", "public/app.json"),),
        (*get("/app.json", "/app.json?v=1", "/app.jsonx"), Call("/app.json", method="POST")),
    ),
    LocalCase(
        "single_file_headers_added_by_the_proxy",
        (local("/app.json", "public/app.json"),),
        get("/app.json"),
        view=observable,
    ),
    LocalCase(
        "single_file_that_is_missing",
        (local("/gone.json", "public/missing.json"),),
        get("/gone.json"),
    ),
    LocalCase(
        "wildcard_to_single_file",
        (local("/any/*", "public/app.json"),),
        get("/any/thing.html", "/any/deep/er.css"),
    ),
    LocalCase(
        "directory_with_wildcard",
        (local("/static/*"),),
        get(
            "/static/app.json",
            "/static/sub/inner.txt",
            "/static/app.json?v=2",
            "/static/missing.json",
            "/static/sub/missing.txt",
        ),
    ),
    LocalCase(
        "directory_index",
        (local("/static/*"),),
        get("/static/", "/static/sub/", "/static/sub", "/static"),
    ),
    LocalCase(
        "directory_without_wildcard",
        (local("/static/"),),
        get("/static/", "/static/app.json"),
    ),
    LocalCase(
        "path_without_slash_or_wildcard_to_directory",
        (local("/static"),),
        get("/static", "/static/app.json"),
    ),
    LocalCase(
        "file_pattern_to_directory",
        (local("/*.json"),),
        get("/app.json", "/sub/app.json", "/notes.txt", "/missing.json"),
    ),
    LocalCase(
        "content_types",
        (local("/*"),),
        get(
            "/app.json",
            "/index.html",
            "/page.htm",
            "/style.css",
            "/image.png",
            "/photo.jpg",
            "/icon.svg",
            "/notes.txt",
            "/feed.xml",
        ),
    ),
    LocalCase("content_type_of_javascript", (local("/*"),), get("/script.js")),
    LocalCase("content_type_of_unknown_extension", (local("/*"),), get("/data.qqq")),
    LocalCase("content_type_without_extension", (local("/*"),), get("/noext")),
    LocalCase("content_type_of_double_extension", (local("/*"),), get("/archive.tar.gz")),
    LocalCase(
        "empty_file",
        (local("/*"),),
        get("/empty.txt"),
    ),
    LocalCase(
        "percent_encoded_file_name",
        (local("/*"),),
        get("/sp%20ace.txt", "/notes%2Etxt"),
    ),
    LocalCase(
        "path_traversal_with_dots",
        (local("/files/*"),),
        get("/files/../secret.txt", "/files/sub/../../secret.txt"),
    ),
    LocalCase(
        "dots_that_stay_inside_the_folder",
        (local("/files/*"),),
        get("/files/sub/../notes.txt"),
    ),
    LocalCase(
        "path_traversal_percent_encoded",
        (local("/files/*"),),
        get(
            "/files/%2e%2e/secret.txt",
            "/files/..%2fsecret.txt",
            "/files/%2e%2e%2fsecret.txt",
            "/files/sub%2f..%2f..%2fsecret.txt",
            "/files/sub%2finner.txt",
        ),
    ),
    LocalCase(
        "case_insensitive_mapping",
        (local("/Mixed/*", case_sensitive=False),),
        get("/mixed/app.json", "/Mixed/app.json", "/Mixed/APP.JSON"),
    ),
    LocalCase(
        "case_sensitive_mapping",
        (local("/Mixed/*", case_sensitive=True),),
        get("/mixed/app.json", "/Mixed/app.json", "/Mixed/APP.JSON"),
    ),
    LocalCase(
        "host_to_directory",
        (LocalMap(Location(host="map-local.localhost"), "public"),),
        get(
            "http://map-local.localhost:{port_a}/app.json",
            "http://map-local.localhost:{port_a}/sub/inner.txt",
        ),
    ),
    LocalCase(
        "two_mappings_for_the_same_source",
        (local("/*", "public/app.json"), local("/*", "public/notes.txt")),
        get("/x"),
    ),
    LocalCase(
        "first_mapping_points_to_a_missing_file",
        (local("/*", "public/missing.json"), local("/*", "public/notes.txt")),
        get("/x"),
    ),
    LocalCase(
        "disabled_mapping",
        (local("/*", "public/app.json", enabled=False),),
        get("/x"),
    ),
    LocalCase(
        "request_that_does_not_match",
        (local("/static/*"),),
        get("/other/app.json"),
    ),
)


def _settings(env: Env) -> Settings:
    items = tuple(
        replace(
            item,
            source=replace(item.source, path=item.source.path.replace("{case}", case.id)),
            local_path=str(env.files / item.local_path),
        )
        for case in CASES
        for item in case.maps
    )
    return Settings(map_local=MapLocal(items=items))


def _url(url: str, case_id: str) -> str:
    return f"http://{{a}}/{case_id}{url}" if url.startswith("/") else url


# O que o Charles faz vs o que o Alfândega faz, caso a caso (viram xfail estrito).
KNOWN_DIFFERENCES = {
    "case_insensitive_mapping": (
        "Deliberate: on Linux Charles does not find APP.JSON for app.json even with Case "
        "sensitive off; Alfândega then looks the local file up ignoring case"
    ),
    "single_file_headers_added_by_the_proxy": (
        "Deliberate: each proxy names its own header with the path of the file served "
        "(X-Charles-Map-Local vs X-Alfandega-Map-Local)"
    ),
    "content_type_of_javascript": (
        "Charles answers application/x-javascript for .js; Alfândega text/javascript"
    ),
    "content_type_of_double_extension": (
        "Charles answers text/plain for .tar.gz; Alfândega application/x-tar"
    ),
}

SCENARIO = Scenario(
    "map-local",
    _settings,
    tuple(
        Case(
            case.id,
            tuple(replace(call, url=_url(call.url, case.id)) for call in case.calls),
            view=case.view,
        )
        for case in CASES
    ),
    FILES,
).differing(KNOWN_DIFFERENCES)

pytestmark = [pytest.mark.charles, requires_charles]


class DescribeMapLocal:
    def test_runs_with_the_tool_active_in_charles(self, lab: Lab) -> None:
        exchange = lab.run(SCENARIO)["single_file"].charles[0]
        assert (exchange.seen, exchange.got.body) == ((), b'{"local":true}')

    @pytest.mark.parametrize("case_id", SCENARIO.params())
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, SCENARIO, case_id)
