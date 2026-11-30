"""AutoSentinel command-line entry point for the KaliDefense package."""

import argparse
import sys

from . import __version__
from .triagem.cli import configurar, executar


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="autosentinel", description="AutoSentinel para KaliDefense")
    sub = parser.add_subparsers(dest="command", required=True)
    configurar(sub.add_parser("triagem", help="Triar exportações locais de autenticação e privilégio"))
    sub.add_parser("version", help="Exibir versão")
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "version":
        print(__version__)
        return 0
    return executar(parser, args)


if __name__ == "__main__":
    raise SystemExit(main())
