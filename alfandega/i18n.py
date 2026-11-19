"""Tradução dos textos com o gettext da biblioteca padrão.

O texto-fonte é o português; as traduções ficam em locale/<língua>/LC_MESSAGES/alfandega.mo
(as fontes em po/). A língua é a do sistema, lida uma vez ao iniciar (LANGUAGE, LC_ALL,
LC_MESSAGES, LANG); sem tradução para ela, fica o português.

`tr` traduz na hora: como a língua não muda durante a execução, pode ser usado também em
constantes de módulo e nos rótulos das configurações. `N_` só marca para a extração um
texto que precisa ficar no original (um valor salvo, como "nenhuma"); ele é traduzido com
`tr` onde é mostrado. O nome não é o `_` de costume porque o código usa `_` como variável
descartável, e uma atribuição a `_` na mesma função quebraria a tradução.
"""

from __future__ import annotations

import gettext
from pathlib import Path

DOMAIN = "alfandega"
LOCALE_DIRECTORY = Path(__file__).with_name("locale")

tr = gettext.translation(DOMAIN, LOCALE_DIRECTORY, fallback=True).gettext


def N_(message: str) -> str:
    return message
