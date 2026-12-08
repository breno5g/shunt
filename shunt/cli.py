"""Linha de comando: janela, modo sem janela ou conversão de sessões."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .core import paths
from .i18n import tr


def _convert(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog=tr("shunt convert"),
        description=tr("Converte uma sessão; os formatos saem dos sufixos"),
    )
    parser.add_argument("entrada", type=Path, help=".har, .chlsj, .chlsx, .trace, .saz, .pcap…")
    parser.add_argument("saida", type=Path, help=tr(".har, .csv ou o formato do mitmproxy"))
    args = parser.parse_args(arguments)
    from .convert import convert

    try:
        count = convert(args.entrada, args.saida)
    except (ValueError, OSError, RuntimeError) as error:
        print(f"shunt: {error}", file=sys.stderr)
        return 1
    print(tr("{count} requisições gravadas em {saida}").format(count=count, saida=args.saida))
    return 0


def _ssl_export(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog=tr("shunt ssl export"),
        description=tr("Exporta o certificado raiz do proxy (como o `charles ssl export`)"),
    )
    parser.add_argument("arquivo", type=Path, help=".pem/.crt (PEM), .cer/.der (DER) ou .p12")
    parser.add_argument("senha", nargs="?", default="", help=tr("obrigatória para .p12/.pfx"))
    args = parser.parse_args(arguments)
    from .proxy.certificates import export_root

    try:
        export_root(Path.home() / ".mitmproxy", args.arquivo, args.senha)
    except ValueError as error:
        print(f"shunt: {error}", file=sys.stderr)
        return 1
    print(tr("Certificado raiz gravado em {arquivo}").format(arquivo=args.arquivo))
    return 0


def main(arguments: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if arguments is None else arguments
    if arguments[:1] == ["convert"]:
        return _convert(arguments[1:])
    if arguments[:2] == ["ssl", "export"]:
        return _ssl_export(arguments[2:])

    parser = argparse.ArgumentParser(
        prog="shunt",
        description=tr("Proxy de depuração HTTP/HTTPS"),
        epilog=tr("Também existem: shunt convert ENTRADA SAIDA; shunt ssl export ARQUIVO"),
    )
    parser.add_argument("sessao", nargs="?", type=Path, help=tr("arquivo de sessão para abrir"))
    parser.add_argument("--port", type=int, default=8888, help=tr("0 deixa o sistema escolher"))
    parser.add_argument(
        "--listen-host",
        default="127.0.0.1",
        help=tr("use 0.0.0.0 para aceitar outros aparelhos (libere o IP em Controle de acesso)"),
    )
    parser.add_argument("--config", type=Path, help=tr("usa este arquivo de configuração"))
    parser.add_argument(
        "--throttling", action="store_true", help=tr("começa com o Throttle ligado")
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help=tr("sem janela; controle pela interface web em http://control.shunt/"),
    )
    parser.add_argument("--version", action="version", version=f"shunt {__version__}")
    args = parser.parse_args(arguments)
    if args.config:
        os.environ["SHUNT_CONFIG"] = str(args.config)
    try:
        paths.migrate_old_directories()
    except OSError as error:  # segue com as pastas novas; as antigas ficam intactas
        print(f"shunt: {error}", file=sys.stderr)
    if args.headless:
        from .headless import run

        return run(args.listen_host, args.port, args.throttling)
    # Só aqui o GTK é carregado: o modo sem janela roda em máquinas sem display.
    from .ui.app import run_window

    return run_window(args.listen_host, args.port, args.sessao, args.throttling)
