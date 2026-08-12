"""Converte a lista de findings num score de 0 a 100."""
from __future__ import annotations

from scanner.findings import Finding, Severity, SEVERITY_WEIGHT


def compute_score(findings: list[Finding]) -> int:
    """
    Começa em 100 e subtrai o peso de cada finding, com diminishing returns:
    o 2º problema do mesmo tipo de severidade pesa menos que o 1º, para
    repositórios com muitos findings do mesmo tipo não irem a 0 de forma
    pouco informativa.
    """
    if not findings:
        return 100

    penalty = 0.0
    counts_by_severity: dict[Severity, int] = {}
    for finding in findings:
        counts_by_severity[finding.severity] = counts_by_severity.get(finding.severity, 0) + 1
        occurrence = counts_by_severity[finding.severity]
        decay = 1 / (1 + 0.3 * (occurrence - 1))  # diminishing returns
        penalty += SEVERITY_WEIGHT[finding.severity] * decay

    score = max(0, round(100 - penalty))
    return score


def summarize_by_severity(findings: list[Finding]) -> dict[str, int]:
    summary = {s.value: 0 for s in Severity}
    for finding in findings:
        summary[finding.severity.value] += 1
    return summary
