"""Tradução: o catálogo em inglês cobre todo texto marcado no código e mantém os marcadores."""

import ast
import gettext
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from alfandega.i18n import DOMAIN, LOCALE_DIRECTORY

PACKAGE = Path(__file__).resolve().parents[1] / "alfandega"
FIELDS = re.compile(r"(?<!\{)\{[^{}]*\}(?!\})")


def marked_texts() -> set[str]:
    """Os textos literais passados a tr() e N_() em todo o pacote."""
    found = set()
    for path in PACKAGE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            call = node if isinstance(node, ast.Call) else None
            name = getattr(call.func, "id", "") if call else ""
            if call and name in ("tr", "N_") and call.args:
                argument = call.args[0]
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                    found.add(argument.value)
    return found


@pytest.fixture(scope="module")
def english() -> gettext.GNUTranslations:
    translation = gettext.translation(DOMAIN, LOCALE_DIRECTORY, languages=["en"])
    assert isinstance(translation, gettext.GNUTranslations)
    return translation


def test_every_marked_text_has_an_english_translation(english: gettext.GNUTranslations) -> None:
    catalog: dict[str, str] = english._catalog  # type: ignore[attr-defined]
    texts = marked_texts()
    assert len(texts) > 600
    assert sorted(text for text in texts if not catalog.get(text)) == []


def test_translations_keep_the_placeholders(english: gettext.GNUTranslations) -> None:
    catalog: dict[str, str] = english._catalog  # type: ignore[attr-defined]
    broken = [
        source
        for source, translated in catalog.items()
        if source and sorted(FIELDS.findall(source)) != sorted(FIELDS.findall(translated))
    ]
    assert broken == []


def test_the_interface_follows_the_system_language() -> None:
    """Com o sistema em inglês, a interface sai em inglês; sem tradução, em português."""
    script = "from alfandega.ui.flows import SEARCH_PLACEHOLDER; print(SEARCH_PLACEHOLDER)"

    def shown(language: str) -> str:
        environment = os.environ | {"LANGUAGE": language, "LC_ALL": "", "LANG": "C.UTF-8"}
        result = subprocess.run(
            [sys.executable, "-c", script],
            env=environment,
            cwd=PACKAGE.parent,
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout.strip()

    assert shown("en_US") == "Filter requests"
    assert shown("pt_BR") == "Filtrar requisições"
    assert shown("fr_FR") == "Filtrar requisições"  # sem tradução: o texto-fonte
