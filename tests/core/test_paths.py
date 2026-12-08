"""Pastas do app: a troca de nome (Alfândega → Shunt) leva configuração, cache e log junto."""

from pathlib import Path

import pytest

from shunt.core import paths

BASES = ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME")


@pytest.fixture
def home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    for variable in BASES:
        monkeypatch.setenv(variable, str(tmp_path / variable))
    monkeypatch.delenv("SHUNT_CONFIG", raising=False)
    return tmp_path


class DescribeMigrateOldDirectories:
    def test_moves_every_old_folder_to_the_new_name(self, home: Path) -> None:
        for variable in BASES:
            (home / variable / "alfandega").mkdir(parents=True)
        (home / "XDG_CONFIG_HOME/alfandega/config.json").write_text("{}")
        (home / "XDG_CONFIG_HOME/alfandega/perfis").mkdir()
        paths.migrate_old_directories()
        assert paths.config_file().read_text() == "{}"
        assert paths.profiles_directory().is_dir()
        assert paths.certificate_cache().parent.is_dir()
        assert paths.log_file().parent.is_dir()
        assert not any((home / variable / "alfandega").exists() for variable in BASES)

    def test_leaves_both_alone_when_the_new_folder_already_exists(self, home: Path) -> None:
        old = home / "XDG_CONFIG_HOME/alfandega/config.json"
        old.parent.mkdir(parents=True)
        old.write_text("antiga")
        paths.config_file().parent.mkdir(parents=True)
        paths.config_file().write_text("nova")
        paths.migrate_old_directories()
        assert old.read_text() == "antiga" and paths.config_file().read_text() == "nova"

    def test_does_nothing_without_old_folders(self, home: Path) -> None:
        paths.migrate_old_directories()
        assert not any((home / variable).exists() for variable in BASES)
