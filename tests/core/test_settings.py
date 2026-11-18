import json
from pathlib import Path

from alfandega.core import settings as settings_store
from alfandega.core.location import Location, Target
from alfandega.core.settings import (
    CUSTOM_PRESET,
    Advanced,
    Breakpoint,
    Breakpoints,
    DnsSpoof,
    DnsSpoofing,
    ExternalProxies,
    ExternalProxy,
    Highlight,
    HostFilter,
    Mirror,
    NetworkProfile,
    Proxy,
    Recording,
    Rewrite,
    RewriteRule,
    RewriteSet,
    Scope,
    Settings,
    Ssl,
    Throttle,
    View,
)

SITE = Target("https", "site.com", 443, "/a")
FULL = Settings(
    proxy=Proxy(socks_enabled=True, allowed_clients=("192.168.0.0/24",)),
    breakpoints=Breakpoints(items=(Breakpoint(Location(host="a.com"), response=True),)),
    rewrite=Rewrite(
        sets=(
            RewriteSet(
                name="auth",
                locations=(Location(host="*.a.com"),),
                rules=(RewriteRule(kind="Add Header", new_name="X-A", new_value="1"),),
            ),
        )
    ),
    block_list=HostFilter(enabled=True, locations=(Location(host="ads.com"),)),
    mirror=Mirror(enabled=True, directory="~/espelho"),
    view=View(highlights=(Highlight(Location(path="/api/*"), color="verde"),)),
    advanced=Advanced(map_remote=("|a|b",)),
)


class DescribePersistence:
    def test_round_trips_nested_settings(self, tmp_path: Path) -> None:
        path = tmp_path / "sub" / "config.json"
        settings_store.save(path, FULL)
        assert settings_store.load(path) == FULL

    def test_uses_defaults_when_the_file_is_missing_or_garbage(self, tmp_path: Path) -> None:
        path = tmp_path / "config.json"
        assert settings_store.load(path) == Settings()
        for garbage in ("{ quebrado", "[1, 2]", '"texto"'):
            path.write_text(garbage)
            assert settings_store.load(path) == Settings()

    def test_keeps_valid_fields_and_drops_invalid_ones(self, tmp_path: Path) -> None:
        path = tmp_path / "config.json"
        document = {
            "version": 2,
            "throttle": {"enabled": True, "latency_ms": "muito"},
            "block_list": {"enabled": 1, "locations": [{"host": "ok.com"}, "lixo", {"host": 7}]},
            "rewrite": {"sets": [{"rules": [{"kind": "Tipo Inventado", "new_name": "X"}]}]},
            "ssl": "ligado",
            "campo_desconhecido": True,
        }
        path.write_text(json.dumps(document))
        loaded = settings_store.load(path)
        assert loaded.throttle == Throttle(enabled=True)
        assert loaded.block_list == HostFilter(locations=(Location(host="ok.com"), Location()))
        assert loaded.rewrite.sets[0].rules == (RewriteRule(new_name="X"),)
        assert loaded.ssl == Ssl()


class DescribeMigrationFromTheFlatFormat:
    def test_converts_the_tools_of_version_0_2(self, tmp_path: Path) -> None:
        path = tmp_path / "config.json"
        old = {
            "map_remote": ["|a|b"],
            "block_list": ["ads.com"],
            "block_drops_connection": True,
            "no_caching": True,
            "dns_spoofing": ["api.com = 10.0.0.5"],
            "mirror_dir": "~/m",
            "throttle": True,
            "throttle_latency_ms": 120,
            "upstream": "http://p:3128",
            "ssl_exclude": ["^banco\\.com:", "regex-livre.*"],
        }
        path.write_text(json.dumps(old))
        assert settings_store.load(path) == Settings(
            advanced=Advanced(map_remote=("|a|b",)),
            block_list=HostFilter(True, True, (Location(host="ads.com"),)),
            allow_list=HostFilter(False, True, ()),
            no_caching=Scope(enabled=True),
            dns_spoofing=DnsSpoofing(items=(DnsSpoof("api.com", "10.0.0.5"),)),
            mirror=Mirror(enabled=True, directory="~/m"),
            throttle=Throttle(
                enabled=True, custom=NetworkProfile(name=CUSTOM_PRESET, latency_ms=120)
            ),
            proxy=Proxy(
                external=ExternalProxies(
                    http=ExternalProxy(host="p", port=3128),
                    https=ExternalProxy(host="p", port=3128),
                )
            ),
            ssl=Ssl(exclude=(Location(host="banco.com"),)),
        )

    def test_converts_the_rules_only_format_of_version_0_1(self, tmp_path: Path) -> None:
        path = tmp_path / "config.json"
        path.write_text(json.dumps({"rules": {"modify_body": ["/a/b"]}}))
        assert settings_store.load(path).advanced == Advanced(modify_body=("/a/b",))


class DescribeScopes:
    def test_covers_everything_only_while_enabled(self) -> None:
        assert Scope(enabled=True).covers(SITE)
        assert not Scope(enabled=False).covers(SITE)

    def test_covers_only_the_selected_locations_when_asked(self) -> None:
        selected = Scope(True, True, (Location(host="site.com"),))
        assert selected.covers(SITE)
        assert not selected.covers(Target("https", "outro.com", 443, "/a"))
        assert not Scope(True, True, ()).covers(SITE)

    def test_recording_honours_include_and_ignore(self) -> None:
        assert Recording().records(SITE)
        assert not Recording(ignore=(Location(host="site.com"),)).records(SITE)
        assert not Recording(include=(Location(host="outro.com"),)).records(SITE)
        both = Recording(include=(Location(host="site.com"),), ignore=(Location(path="/a"),))
        assert not both.records(SITE)


class DescribeThrottleProfiles:
    def test_uses_the_custom_values_by_default(self) -> None:
        custom = NetworkProfile(name=CUSTOM_PRESET, download_kbps=10, latency_ms=7)
        assert Throttle(custom=custom).profile() == custom

    def test_uses_a_builtin_profile_by_name(self) -> None:
        profile = Throttle(preset="3G").profile()
        assert (profile.download_kbps, profile.upload_kbps, profile.latency_ms) == (1600, 750, 150)

    def test_prefers_a_saved_profile_with_the_same_name(self) -> None:
        mine = NetworkProfile(name="3G", download_kbps=1)
        assert Throttle(preset="3G", saved_profiles=(mine,)).profile() == mine

    def test_lists_builtin_and_saved_profile_names_once(self) -> None:
        names = Throttle(saved_profiles=(NetworkProfile(name="Meu"),)).preset_names()
        assert names[0] == CUSTOM_PRESET and "56 kbps Modem" in names and names[-1] == "Meu"
        assert len(names) == len(set(names))

    def test_falls_back_to_custom_when_the_saved_profile_no_longer_exists(self) -> None:
        loaded = settings_store.from_json(
            Throttle, {"preset": "Perfil removido", "custom": {"latency_ms": 9}}
        )
        assert loaded.preset == "Perfil removido" and loaded.profile().latency_ms == 9


class DescribeMigrationFromVersion2:
    def test_moves_the_single_external_proxy_and_the_flat_throttle_values(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "config.json"
        old = {
            "version": 2,
            "proxy": {
                "external_proxy": "http://proxy.empresa:8080",
                "external_proxy_auth": "ana:s3nha",
                "external_proxy_bypass": ["*.interno"],
                "socks_enabled": True,
            },
            "throttle": {"enabled": True, "preset": "3G", "download_kbps": 64, "mtu_bytes": 576},
        }
        path.write_text(json.dumps(old))
        loaded = settings_store.load(path)
        expected_proxy = ExternalProxy("proxy.empresa", 8080, "basic", "ana", "s3nha")
        assert loaded.proxy == Proxy(
            socks_enabled=True,
            external=ExternalProxies(expected_proxy, expected_proxy, bypass=("*.interno",)),
        )
        assert loaded.throttle == Throttle(
            enabled=True,
            preset="3G",
            custom=NetworkProfile(name=CUSTOM_PRESET, download_kbps=64, mtu_bytes=576),
        )

    def test_saves_as_version_3(self, tmp_path: Path) -> None:
        settings_store.save(tmp_path / "c.json", Settings())
        assert json.loads((tmp_path / "c.json").read_text())["version"] == 3
