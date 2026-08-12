"""Formatação do relatório final — texto legível para terminal e JSON para integração."""
from __future__ import annotations

import json

from scanner.engine import ScanReport
from scanner.findings import Severity

_SEVERITY_LABEL = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH    ",
    Severity.MEDIUM: "MEDIUM  ",
    Severity.LOW: "LOW     ",
}


def format_text_report(report: ScanReport) -> str:
    lines = ["SECURITY REPORT", "=" * 60, ""]

    if not report.findings:
        lines.append("Nenhum problema encontrado pelas regras atuais.")
    else:
        for finding in report.sorted_findings():
            label = _SEVERITY_LABEL[finding.severity]
            lines.append(f"{label}  {finding.message}")
            lines.append(f"          {finding.file}:{finding.line}")
            if finding.snippet:
                lines.append(f"          > {finding.snippet}")
            lines.append("")

    lines.append("-" * 60)
    lines.append(f"Ficheiros analisados: {report.files_scanned} (ignorados: {report.files_skipped})")
    by_sev = report.by_severity()
    lines.append(
        f"Resumo: {by_sev['CRITICAL']} critical, {by_sev['HIGH']} high, "
        f"{by_sev['MEDIUM']} medium, {by_sev['LOW']} low"
    )
    lines.append(f"Score: {report.score}/100")
    return "\n".join(lines)


def format_json_report(report: ScanReport) -> str:
    payload = {
        "score": report.score,
        "files_scanned": report.files_scanned,
        "files_skipped": report.files_skipped,
        "summary": report.by_severity(),
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "message": f.message,
                "file": f.file,
                "line": f.line,
                "snippet": f.snippet,
            }
            for f in report.sorted_findings()
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)
