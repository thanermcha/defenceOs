"""Subcomando de triagem do AutoSentinel."""
import argparse
import sys
from itertools import chain
from pathlib import Path

from .adaptadores import debian, windows
from .eventos import EntradaInvalida, jsonl, ordenar, serializar
from .journal import identidades, journal
from .regras import relatorio


def janela(valor):
    try:
        minutos = int(valor)
    except ValueError:
        minutos = 0
    if not 1 <= minutos <= 1440:
        raise argparse.ArgumentTypeError("informe um inteiro entre 1 e 1440")
    return minutos


def configurar(cli):
    comandos = cli.add_subparsers(dest="comando", required=True)
    importar = comandos.add_parser("importar", help="normalizar exportações para JSONL")
    importar.add_argument("--debian", type=Path, action="append", default=[], help="projeção Debian JSONL")
    importar.add_argument("--journal-debian", type=Path, action="append", default=[], help="exportação journalctl -o json")
    importar.add_argument("--identidades-debian", type=Path, help="mapa JSON de host e login UID para conta")
    importar.add_argument("--grupo-privilegiado", action="append", help="grupo privilegiado Debian, padrão sudo")
    importar.add_argument("--windows", type=Path, action="append", default=[], help="XML do canal Security")
    importar.add_argument("--chave", required=True, type=Path, help="arquivo local com 32 bytes")
    for comando, descricao in [("listar", "listar eventos normalizados"), ("exportar", "gerar relatório em Markdown")]:
        parser = comandos.add_parser(comando, help=descricao)
        parser.add_argument("eventos", type=Path, nargs="+")
        if comando == "exportar":
            parser.add_argument("--janela-minutos", type=janela,
                                default=15, metavar="1–1440")

def processar(args):
    if args.comando == "importar":
        with args.chave.open("rb") as arquivo:
            chave = arquivo.read(33)
        if len(chave) != 32:
            raise EntradaInvalida("a chave deve conter exatamente 32 bytes")
        mapa = identidades(args.identidades_debian) if args.identidades_debian else {}
        grupos = frozenset(args.grupo_privilegiado or ["sudo"])
        eventos = ordenar(chain(
            chain.from_iterable(debian(caminho, chave) for caminho in args.debian),
            chain.from_iterable(journal(caminho, chave, mapa, grupos) for caminho in args.journal_debian),
            chain.from_iterable(windows(caminho, chave) for caminho in args.windows),
        ))
    else:
        eventos = ordenar(evento for caminho in args.eventos for evento in jsonl(caminho))
    if args.comando == "exportar":
        print(relatorio(eventos, args.janela_minutos))
    else:
        for evento in eventos:
            print(serializar(evento))


def executar(parser, args):
    if args.comando == "importar":
        if not (args.debian or args.journal_debian or args.windows):
            parser.error("importar requer --debian, --journal-debian ou --windows")
        if (args.identidades_debian or args.grupo_privilegiado) and not args.journal_debian:
            parser.error("opções de identidade e grupo requerem --journal-debian")
    try:
        processar(args)
    except EntradaInvalida as erro:
        print(f"Entrada inválida — {erro}", file=sys.stderr)
        return 2
    except UnicodeError:
        print("Entrada inválida — codificação incompatível", file=sys.stderr)
        return 2
    except OSError as erro:
        print(f"Erro de E/S — {erro.strerror or type(erro).__name__}", file=sys.stderr)
        return 2
    return 0
