"""
Regras baseadas em texto — para padrões que não valem a pena modelar em AST,
como configurações Django/Flask escritas como atribuições de módulo simples,
ou credenciais embutidas em URLs.
"""
from __future__ import annotations

import re

from scanner.findings import Finding, Severity

# user:password@host em URLs (http, ftp, postgres, mysql, etc.)
_URL_CREDENTIALS_RE = re.compile(r"[a-zA-Z][\w+.-]*://[^\s'\"/]+:[^\s'\"/@]+@")

_DJANGO_DEBUG_RE = re.compile(r"^\s*DEBUG\s*=\s*True\s*$")


def scan_text(filename: str, source_code: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = source_code.splitlines()

    for i, line in enumerate(lines, start=1):
        if _URL_CREDENTIALS_RE.search(line):
            findings.append(
                Finding(
                    rule_id="hardcoded-url-credentials",
                    severity=Severity.CRITICAL,
                    message="Credenciais embutidas diretamente num URL de conexão.",
                    file=filename,
                    line=i,
                    snippet=line.strip(),
                )
            )
        if _DJANGO_DEBUG_RE.match(line):
            findings.append(
                Finding(
                    rule_id="debug-mode-enabled",
                    severity=Severity.MEDIUM,
                    message="DEBUG = True ao nível do módulo — típico de settings.py Django deixado em modo debug.",
                    file=filename,
                    line=i,
                    snippet=line.strip(),
                )
            )

    return findings
