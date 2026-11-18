"""Testes diferenciais contra o Charles de verdade.

Rodam só com as duas variáveis definidas:

    CHARLES_BIN=/caminho/charles/bin/charles \\
    CHARLES_BASE_CONFIG=/caminho/copia-do-charles.config \\
    python -m pytest tests/differential -m charles

A configuração base deve ser uma CÓPIA do ~/.charles.config (ela leva o registro; sem ele o
Charles espera 10 s para subir). O original nunca é lido nem gravado pelos testes.
"""

from pathlib import Path

import pytest

from .harness import Lab, charles_paths


@pytest.fixture(scope="session")
def lab(tmp_path_factory: pytest.TempPathFactory) -> Lab:
    paths = charles_paths()
    if paths is None:
        pytest.skip("CHARLES_BIN e CHARLES_BASE_CONFIG não definidos")
    binary, base_config = paths
    if base_config.resolve() == (Path.home() / ".charles.config").resolve():
        pytest.fail("CHARLES_BASE_CONFIG deve ser uma cópia, não o ~/.charles.config")
    return Lab(binary, base_config, tmp_path_factory.mktemp("charles"))
