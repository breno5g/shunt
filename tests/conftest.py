"""Os testes conferem os textos no idioma-fonte (português), seja qual for o do sistema."""

import os
from pathlib import Path

import pytest

os.environ["LANGUAGE"] = "pt_BR"  # lido pelo gettext ao importar shunt.i18n


@pytest.fixture(autouse=True)
def private_cache(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """O cache de certificados fica numa pasta temporária, nunca no ~/.cache de verdade."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
