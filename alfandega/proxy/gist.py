"""Publish Gist: publica arquivos como um Gist secreto pelo `gh` do próprio usuário.

Quem fala com o GitHub é o GitHub CLI já autenticado; o app nunca vê nem guarda token.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path

from ..i18n import tr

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
            tr("O GitHub CLI (gh) não está instalado. Instale-o e rode `gh auth login`.")
        ) from None
    except subprocess.TimeoutExpired:
        raise ValueError(
            tr(
                "O gh não respondeu em {TIMEOUT_SECONDS} s. Confira no GitHub se o Gist foi criado."
            ).format(TIMEOUT_SECONDS=TIMEOUT_SECONDS)
        ) from None
    except OSError as error:
        raise ValueError(
            tr("Não foi possível executar o gh: {error}").format(error=error)
        ) from error


def _created_url(result: subprocess.CompletedProcess[str]) -> str:
    stderr = (result.stderr or "").strip()
    if result.returncode == _AUTH_REQUIRED or "gh auth login" in stderr:
        raise ValueError(tr("O gh não está autenticado. Rode `gh auth login` no terminal."))
    if result.returncode != 0:
        reason = stderr or tr("código {returncode}").format(returncode=result.returncode)
        raise ValueError(tr("O gh não criou o Gist: {reason}").format(reason=reason))
    urls = _URL.findall(result.stdout or "")
    if not urls:
        raise ValueError(tr("O gh terminou sem informar a URL do Gist"))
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
        reason = (
            tr("o arquivo {blank} está vazio").format(blank=blank[0])
            if blank
            else tr("nenhum arquivo foi dado")
        )
        raise ValueError(tr("Nada para publicar no Gist: {reason}").format(reason=reason))
    with tempfile.TemporaryDirectory(prefix="alfandega-gist-") as folder:
        paths = [Path(folder, name) for name in _safe_names(files)]
        for path, content in zip(paths, files.values(), strict=True):
            path.write_text(content, encoding="utf-8", errors="replace", newline="")
        argv = ["gh", "gist", "create", "--desc", description, *map(str, paths)]
        return _created_url(_gh(run, argv))
