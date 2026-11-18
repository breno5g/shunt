"""No Caching, Block Cookies e DNS Spoofing comparados com o Charles."""

import pytest

from alfandega.core.location import Location
from alfandega.core.settings import DnsSpoof, DnsSpoofing, Scope, Settings

from .harness import (
    Call,
    Case,
    Exchange,
    Lab,
    Reply,
    Scenario,
    assert_same,
    requires_charles,
)

REQUEST_HEADERS = (
    ("If-Modified-Since", "Wed, 01 Jan 2025 00:00:00 GMT"),
    ("If-None-Match", '"v1"'),
    ("Cache-Control", "max-age=0"),
    ("Pragma", "client-pragma"),
    ("Cookie", "a=1; b=2"),
    ("X-Keep", "kept"),
)
CACHEABLE = Reply(
    headers=(
        ("Content-Type", "application/json"),
        ("Expires", "Wed, 01 Jan 2030 00:00:00 GMT"),
        ("Last-Modified", "Wed, 01 Jan 2025 00:00:00 GMT"),
        ("ETag", '"v1"'),
        ("Cache-Control", "public, max-age=3600"),
        ("Pragma", "server-pragma"),
        ("Age", "10"),
        ("Vary", "Cookie"),
        ("Set-Cookie", "a=1"),
        ("Set-Cookie", "b=2; Path=/"),
        ("X-Keep", "kept"),
    )
)
BARE = Reply(headers=(("Content-Type", "text/plain"),), body=b"bare")


def calls(path: str) -> tuple[Call, ...]:
    return (
        Call("http://{a}" + path, headers=REQUEST_HEADERS, reply=CACHEABLE),
        Call("http://{a}" + path, reply=BARE),
    )


# O que o Charles faz vs o que o Alfândega faz (viram xfail estrito).
GATEWAY_ERROR = (
    "Charles answers 503 with its error page when the host does not resolve; "
    "Alfândega answers 502 Bad Gateway"
)


def cookies(exchange: Exchange) -> list[list[str]]:
    """Só os cookies: os que a origem recebeu e os Set-Cookie que o cliente recebeu."""
    return [
        [value for seen in exchange.seen for name, value in seen.headers if name == "Cookie"],
        [value for name, value in exchange.got.headers if name.lower() == "set-cookie"],
    ]


NO_CACHING_EVERYWHERE = Scenario(
    "no-caching-everywhere",
    lambda _env: Settings(
        no_caching=Scope(enabled=True),
        block_cookies=Scope(True, True, (Location(path="/cookies/*"),)),
    ),
    (
        Case("no_caching_on_every_location", calls("/any/x")),
        Case("block_cookies_on_selected_location", calls("/cookies/x"), view=cookies),
        Case("block_cookies_outside_selected_location", calls("/any/x"), view=cookies),
    ),
)
BLOCK_COOKIES_EVERYWHERE = Scenario(
    "block-cookies-everywhere",
    lambda _env: Settings(
        block_cookies=Scope(enabled=True),
        no_caching=Scope(True, True, (Location(path="/caching/*"),)),
    ),
    (
        Case("block_cookies_on_every_location", calls("/any/x")),
        Case("no_caching_on_selected_location", calls("/caching/x")),
        Case("no_caching_outside_selected_location", calls("/any/x")),
    ),
)


def reached(exchange: Exchange) -> list[tuple[str, str, list[str]]]:
    """Só a origem: quem recebeu, que caminho e que Host (erros de DNS variam por proxy)."""
    return [
        (seen.origin, seen.path, [value for name, value in seen.headers if name.lower() == "host"])
        for seen in exchange.seen
    ]


def lookups(*hosts: str) -> tuple[Call, ...]:
    return tuple(Call(f"http://{host}:{{port_a}}/x") for host in hosts)


DNS = Scenario(
    "dns-spoofing",
    lambda _env: Settings(
        dns_spoofing=DnsSpoofing(
            items=(
                DnsSpoof("spoofed.test", "127.0.0.1"),
                DnsSpoof("*.wild.test", "127.0.0.1"),
                DnsSpoof("MiXed.case.test", "127.0.0.1"),
                DnsSpoof("off.test", "127.0.0.1", enabled=False),
                DnsSpoof("h?st.mark.test", "127.0.0.1"),
            )
        )
    ),
    (
        Case("dns_exact_host", lookups("spoofed.test")),
        Case("dns_exact_host_does_not_cover_subdomains", lookups("api.spoofed.test"), view=reached),
        Case(
            "dns_wildcard_host",
            lookups("api.wild.test", "a.b.wild.test", "wild.test"),
            view=reached,
        ),
        Case("dns_host_in_other_case", lookups("mixed.case.test", "MIXED.CASE.TEST"), view=reached),
        Case(
            "dns_question_mark_wildcard", lookups("host.mark.test", "hst.mark.test"), view=reached
        ),
        Case("dns_disabled_entry", lookups("off.test"), view=reached),
        Case("dns_error_for_unresolvable_host", lookups("unknown.test")),
    ),
).differing({"dns_error_for_unresolvable_host": GATEWAY_ERROR})

pytestmark = [pytest.mark.charles, requires_charles]


class DescribeNoCaching:
    def test_runs_with_the_tool_active_in_charles(self, lab: Lab) -> None:
        exchange = lab.run(NO_CACHING_EVERYWHERE)["no_caching_on_every_location"].charles[0]
        assert "If-None-Match" not in dict(exchange.seen[0].headers)

    @pytest.mark.parametrize("case_id", NO_CACHING_EVERYWHERE.params("no_caching"))
    def test_matches_charles_on_every_location(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, NO_CACHING_EVERYWHERE, case_id)

    @pytest.mark.parametrize("case_id", BLOCK_COOKIES_EVERYWHERE.params("no_caching"))
    def test_matches_charles_on_selected_locations(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, BLOCK_COOKIES_EVERYWHERE, case_id)


class DescribeBlockCookies:
    def test_runs_with_the_tool_active_in_charles(self, lab: Lab) -> None:
        exchange = lab.run(BLOCK_COOKIES_EVERYWHERE)["block_cookies_on_every_location"].charles[0]
        assert "Cookie" not in dict(exchange.seen[0].headers)

    @pytest.mark.parametrize("case_id", BLOCK_COOKIES_EVERYWHERE.params("block_cookies"))
    def test_matches_charles_on_every_location(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, BLOCK_COOKIES_EVERYWHERE, case_id)

    @pytest.mark.parametrize("case_id", NO_CACHING_EVERYWHERE.params("block_cookies"))
    def test_matches_charles_on_selected_locations(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, NO_CACHING_EVERYWHERE, case_id)


class DescribeDnsSpoofing:
    def test_runs_with_the_tool_active_in_charles(self, lab: Lab) -> None:
        exchange = lab.run(DNS)["dns_exact_host"].charles[0]
        assert [seen.origin for seen in exchange.seen] == ["a"]

    @pytest.mark.parametrize("case_id", DNS.params())
    def test_matches_charles(self, lab: Lab, case_id: str) -> None:
        assert_same(lab, DNS, case_id)
