import pytest

from alfandega.core.location import (
    Location,
    Target,
    any_matches,
    location_of_url,
    tail_after_folder,
    wildcard_source,
)

API = Target("https", "api.exemplo.com", 443, "/v1/users/42", "full=1&page=2")


class DescribeLocationMatching:
    def test_matches_anything_when_every_field_is_blank(self) -> None:
        assert Location().matches(API)

    @pytest.mark.parametrize(
        "location",
        [
            Location(protocol="https"),
            Location(host="API.Exemplo.com"),
            Location(host="*.exemplo.com"),
            Location(host="api.exempl?.com"),
            Location(port="443"),
            Location(port="44*"),
            Location(path="/v1/users/42"),
            Location(path="/v1/*"),
            Location(path="v1/*"),
            Location(path="*/42"),
            Location(path="/V1/USERS/*"),
            Location(query="full=*"),
            Location(query="page=2"),
            Location(query="PAGE=2"),
            Location(query="ull=1&pa"),
            Location(protocol="https", host="*.exemplo.com", port="443", path="/v1/*"),
        ],
    )
    def test_matches(self, location: Location) -> None:
        assert location.matches(API)

    @pytest.mark.parametrize(
        "location",
        [
            Location(protocol="http"),
            Location(host="exemplo.com"),
            Location(host="*.outro.com"),
            Location(port="80"),
            Location(path="/v1"),
            Location(path="/v1/users"),
            Location(query="full=0"),
            Location(host="*.exemplo.com", path="/v2/*"),
        ],
    )
    def test_does_not_match(self, location: Location) -> None:
        assert not location.matches(API)

    def test_treats_regex_metacharacters_literally(self) -> None:
        assert not Location(host="api.exemplo.com").matches(
            Target("https", "apiXexemplo.com", 443, "/")
        )
        assert Location(path="/a(b)+").matches(Target("http", "h", 80, "/a(b)+"))

    def test_a_directory_pattern_matches_the_directory_but_not_the_bare_name(self) -> None:
        directory = Location(path="/dir/*")
        assert directory.matches(Target("http", "h", 80, "/dir/"))
        assert not directory.matches(Target("http", "h", 80, "/dir"))

    def test_disabled_locations_are_skipped_in_lists(self) -> None:
        assert any_matches((Location(host="*.exemplo.com"),), API)
        assert not any_matches((Location(host="*.exemplo.com", enabled=False),), API)
        assert not any_matches((), API)


class DescribeTailAfterFolder:
    @pytest.mark.parametrize(
        ("pattern", "path", "tail"),
        [
            ("/api/*", "/api/users/7", "users/7"),
            ("/api/*", "/api/", ""),
            ("/*.php", "/sub/page.php", "sub/page.php"),
            ("api/*", "/api/x", "x"),
            ("", "/a/b", "a/b"),
            ("/a/*/c*", "/a/b/cd", "cd"),
        ],
    )
    def test_returns_what_comes_after_the_folder_of_a_wildcard_pattern(
        self, pattern: str, path: str, tail: str
    ) -> None:
        assert tail_after_folder(pattern, path) == tail

    @pytest.mark.parametrize("pattern", ["/api", "/api/", "/old.json", "/a/*/c"])
    def test_returns_none_when_the_last_segment_has_no_wildcard(self, pattern: str) -> None:
        assert tail_after_folder(pattern, "/qualquer/coisa") is None


def test_wildcard_source_is_a_regex_equivalent_to_the_pattern() -> None:
    assert wildcard_source("") == ".*"
    assert wildcard_source("*.exemplo.com") == r".*\.exemplo\.com"


def test_location_of_url_matches_exactly_that_url() -> None:
    location = location_of_url("https://api.exemplo.com:8443/v1/users?full=1")
    assert location == Location("https", "api.exemplo.com", "8443", "/v1/users", "full=1")
    assert str(location) == "https://api.exemplo.com:8443/v1/users?full=1"
    assert str(Location(host="x.com")) == "*://x.com"
