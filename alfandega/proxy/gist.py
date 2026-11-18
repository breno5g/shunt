"""Publish Gist: publica arquivos como um Gist secreto pelo `gh` do próprio usuário.

Quem fala com o GitHub é o GitHub CLI já autenticado; o app nunca vê nem guarda token.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path

TIMEOUT_SECONDS = 60

_AUTH_REQUIRED = 4  # código de saída documentado em `gh help exit-codes`
# Fora da lista ficam separadores de caminho, controles e curingas (o gh expande padrões).
_UNSAFE = re.compile(r"[^\w.+@,=() -]")
_URL = re.compile(r"https?://\S+")
_MAX_STEM, _MAX_SUFFIX = 48, 12  # cabe no limite de 255 bytes por nome, mesmo com acentos


def _safe_names(names: Iterable[str]) -> list[str]:
    """Nomes de arquivo sem caminho, sem ponto inicial, curtos, não vazios e sem repetição."""
    safe: list[str] = []
    for name in names:
        clean = Path(_UNSAFE.sub("_", name).strip(" ").lstrip(". ") or "arquivo.txt")
        stem, suffix = clean.stem[:_MAX_STEM], clean.suffix[:_MAX_SUFFIX]
        candidate, copy = stem + suffix, 1
        while candidate in safe:
            copy += 1
            candidate = f"{stem}-{copy}{suffix}"
        safe.append(candidate)
    return safe


def _gh(
    run: Callable[..., subprocess.CompletedProcess[str]], argv: list[str]
) -> subprocess.CompletedProcess[str]:
    try:
        return run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        raise ValueError(
            "O GitHub CLI (gh) não está instalado. Instale-o e rode `gh auth login`."
        ) from None
    except subprocess.TimeoutExpired:
        raise ValueError(
            f"O gh não respondeu em {TIMEOUT_SECONDS} s. Confira no GitHub se o Gist foi criado."
        ) from None
    except OSError as error:
        raise ValueError(f"Não foi possível executar o gh: {error}") from error


def _created_url(result: subprocess.CompletedProcess[str]) -> str:
    stderr = (result.stderr or "").strip()
    if result.returncode == _AUTH_REQUIRED or "gh auth login" in stderr:
        raise ValueError("O gh não está autenticado. Rode `gh auth login` no terminal.")
    if result.returncode != 0:
        raise ValueError(f"O gh não criou o Gist: {stderr or f'código {result.returncode}'}")
    urls = _URL.findall(result.stdout or "")
    if not urls:
        raise ValueError("O gh terminou sem informar a URL do Gist")
    return urls[-1]


def publish(
    files: dict[str, str],
    description: str,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> str:
    """Cria um Gist secreto com os arquivos dados e devolve a URL.

    Os nomes perdem caminho, ponto inicial e caracteres estranhos, e os arquivos passam
    por um diretório temporário privado, apagado no fim. Levanta ValueError, com mensagem
    pronta para a tela, se não houver o que publicar (o GitHub recusa arquivo vazio) ou
    se o `gh` faltar, não estiver autenticado, demorar demais, falhar ou não informar a URL.
    """
    blank = [name for name, content in files.items() if not content.strip()]
    if not files or blank:
        reason = f"o arquivo {blank[0]} está vazio" if blank else "nenhum arquivo foi dado"
        raise ValueError(f"Nada para publicar no Gist: {reason}")
    with tempfile.TemporaryDirectory(prefix="alfandega-gist-") as folder:
        paths = [Path(folder, name) for name in _safe_names(files)]
        for path, content in zip(paths, files.values(), strict=True):
            path.write_text(content, encoding="utf-8", errors="replace", newline="")
        argv = ["gh", "gist", "create", "--desc", description, *map(str, paths)]
        return _created_url(_gh(run, argv))
