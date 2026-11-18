from pathlib import Path

import pytest

from alfandega.core import profiles
from alfandega.core.settings import Scope, Settings

WORK = Settings(no_caching=Scope(enabled=True))


class DescribeProfiles:
    def test_saves_lists_loads_and_deletes(self, tmp_path: Path) -> None:
        directory = tmp_path / "perfis"
        assert profiles.names(directory) == []
        profiles.save(directory, "Trabalho", WORK)
        profiles.save(directory, "casa 2", Settings())
        assert profiles.names(directory) == ["Trabalho", "casa 2"]
        assert profiles.load(directory, " Trabalho ") == WORK
        profiles.delete(directory, "Trabalho")
        profiles.delete(directory, "Trabalho")  # apagar de novo não é erro
        assert profiles.names(directory) == ["casa 2"]

    def test_refuses_to_load_a_missing_profile(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="não existe"):
            profiles.load(tmp_path, "sumiu")

    @pytest.mark.parametrize("name", ["", "  ", "../fora", "a/b", ".oculto", "x" * 70, "fim."])
    def test_refuses_names_that_could_leave_the_folder(self, tmp_path: Path, name: str) -> None:
        for operation in (
            lambda: profiles.save(tmp_path / "perfis", name, WORK),
            lambda: profiles.load(tmp_path / "perfis", name),
            lambda: profiles.delete(tmp_path / "perfis", name),
        ):
            with pytest.raises(ValueError, match="inválido"):
                operation()
        assert not list(tmp_path.rglob("*.json"))
