"""CLI: python scanner_cli.py ./meu_projeto [--json] [--fail-on HIGH]"""
from __future__ import annotations

import argparse
import sys

from scanner.engine import scan_project
from scanner.findings import Severity, SEVERITY_ORDER
from scanner.report import format_json_report, format_text_report


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Mini SAST scanner para projetos Python — deteta padrões de código perigosos via AST."
    )
    parser.add_argument("path", help="Caminho para o projeto Python a analisar")
    parser.add_argument("--json", action="store_true", help="Output em JSON em vez de texto")
    parser.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "none"],
        default="none",
        help="Sai com código de erro se houver findings desta severidade ou mais graves (útil em CI).",
    )
    args = parser.parse_args()

    report = scan_project(args.path)

    if args.json:
        print(format_json_report(report))
    else:
        print(format_text_report(report))

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[Severity(args.fail_on)]
        has_blocking = any(SEVERITY_ORDER[f.severity] <= threshold for f in report.findings)
        if has_blocking:
            sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
