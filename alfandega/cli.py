"""Linha de comando: janela, modo sem janela ou conversão de sessões."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__


def _convert(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="alfandega convert", description="Converte uma sessão; os formatos saem dos sufixos"
    )
    parser.add_argument("entrada", type=Path, help=".har, .chlsj, .chlsx, .trace, .saz, .pcap…")
    parser.add_argument("saida", type=Path, help=".har, .csv ou o formato do mitmproxy")
    args = parser.parse_args(arguments)
    from .convert import convert

    try:
        count = convert(args.entrada, args.saida)
    except (ValueError, OSError, RuntimeError) as error:
        print(f"alfandega: {error}", file=sys.stderr)
        return 1
    print(f"{count} requisições gravadas em {args.saida}")
    return 0


def _ssl_export(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="alfandega ssl export",
        description="Exporta o certificado raiz do proxy (como o `charles ssl export`)",
    )
    parser.add_argument("arquivo", type=Path, help=".pem/.crt (PEM), .cer/.der (DER) ou .p12")
    parser.add_argument("senha", nargs="?", default="", help="obrigatória para .p12/.pfx")
    args = parser.parse_args(arguments)
    from .proxy.certificates import export_root

    try:
        export_root(Path.home() / ".mitmproxy", args.arquivo, args.senha)
    except ValueError as error:
        print(f"alfandega: {error}", file=sys.stderr)
        return 1
    print(f"Certificado raiz gravado em {args.arquivo}")
    return 0


def main(arguments: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if arguments is None else arguments
    if arguments[:1] == ["convert"]:
        return _convert(arguments[1:])
    if arguments[:2] == ["ssl", "export"]:
        return _ssl_export(arguments[2:])

    parser = argparse.ArgumentParser(
        prog="alfandega",
        description="Proxy de depuração HTTP/HTTPS",
        epilog="Também existem: alfandega convert ENTRADA SAIDA; alfandega ssl export ARQUIVO",
    )
    parser.add_argument("sessao", nargs="?", type=Path, help="arquivo de sessão para abrir")
    parser.add_argument("--port", type=int, default=8888, help="0 deixa o sistema escolher")
    parser.add_argument(
        "--listen-host",
        default="127.0.0.1",
        help="use 0.0.0.0 para aceitar outros aparelhos (libere o IP em Controle de acesso)",
    )
    parser.add_argument("--config", type=Path, help="usa este arquivo de configuração")
    parser.add_argument("--throttling", action="store_true", help="começa com o Throttle ligado")
    parser.add_argument(
        "--headless",
        action="store_true",
        help="sem janela; controle pela interface web em http://control.alfandega/",
    )
    parser.add_argument("--version", action="version", version=f"alfandega {__version__}")
    args = parser.parse_args(arguments)
    if args.config:
        os.environ["ALFANDEGA_CONFIG"] = str(args.config)
    if args.headless:
        from .headless import run

        return run(args.listen_host, args.port, args.throttling)
    # Só aqui o GTK é carregado: o modo sem janela roda em máquinas sem display.
    from .ui.app import run_window

    return run_window(args.listen_host, args.port, args.sessao, args.throttling)
