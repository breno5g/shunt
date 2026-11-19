"""Os testes conferem os textos no idioma-fonte (português), seja qual for o do sistema."""

import os

os.environ["LANGUAGE"] = "pt_BR"  # lido pelo gettext ao importar alfandega.i18n
