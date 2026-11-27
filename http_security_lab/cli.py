"""Interface de arquivos locais; não há cliente HTTP nem opção de URL remota."""

import argparse
from pathlib import Path
import sys
from typing import Sequence

from . import __version__
from .analysis import analyze
from .input import InputError, MAX_BYTES, parse_capture
from .models import SEVERITIES
from .report import render_json, render_markdown


def _local_path(value: str) -> Path:
    if "://" in value or value.startswith(("//", "\\\\")):
        raise InputError("Use um caminho de arquivo local, não uma URL ou caminho UNC.")
    return Path(value)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="http-security-lab",
        description="Analisa uma resposta HTTP salva em JSON, sem acessar a rede.",
        epilog="A saída contém evidências limitadas à captura, sem nota ou certificação de segurança.",
    )
    parser.add_argument("input", help="captura JSON local; use - para ler de stdin")
    parser.add_argument("--format", choices=("json", "markdown"), default="markdown", help="formato do relatório (padrão: markdown)")
    parser.add_argument("--output", help="novo arquivo de saída; não sobrescreve arquivos existentes")
    parser.add_argument("--fail-on", choices=SEVERITIES, help="retorna 1 quando há achado nesta severidade ou superior")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.input == "-":
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
        else:
            path = _local_path(args.input)
            if not path.is_file():
                raise InputError("A entrada deve ser um arquivo regular local existente.")
            with path.open("rb") as source:
                data = source.read(MAX_BYTES + 1)
        result = analyze(parse_capture(data))
        rendered = render_json(result) if args.format == "json" else render_markdown(result)
        if args.output:
            path = _local_path(args.output)
            with path.open("x", encoding="utf-8", newline="\n") as destination:
                destination.write(rendered)
        else:
            sys.stdout.write(rendered)
        if args.fail_on:
            threshold = SEVERITIES.index(args.fail_on)
            if any(SEVERITIES.index(item.severity) >= threshold for item in result.findings):
                return 1
        return 0
    except InputError as exc:
        print(f"Erro: {exc}", file=sys.stderr)
    except FileExistsError:
        print("Erro: o arquivo de saída já existe; escolha outro nome.", file=sys.stderr)
    except (OSError, UnicodeError):
        print("Erro: não foi possível ler a entrada ou escrever o relatório local.", file=sys.stderr)
    return 2
