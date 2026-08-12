"""Testes para o cálculo do score."""
from scanner.findings import Finding, Severity
from scanner.scoring import compute_score, summarize_by_severity


def _finding(severity):
    return Finding(rule_id="x", severity=severity, message="m", file="f.py", line=1)


def test_no_findings_gives_perfect_score():
    assert compute_score([]) == 100


def test_single_critical_finding_lowers_score():
    score = compute_score([_finding(Severity.CRITICAL)])
    assert score == 75  # 100 - 25


def test_score_never_goes_below_zero():
    findings = [_finding(Severity.CRITICAL) for _ in range(20)]
    score = compute_score(findings)
    assert score >= 0


def test_repeated_findings_have_diminishing_impact():
    # A 2ª ocorrência da mesma severidade deve pesar menos que a 1ª
    one_finding_score = compute_score([_finding(Severity.HIGH)])
    two_findings_score = compute_score([_finding(Severity.HIGH), _finding(Severity.HIGH)])
    penalty_first = 100 - one_finding_score
    penalty_second_only = (100 - two_findings_score) - penalty_first
    assert penalty_second_only < penalty_first


def test_summarize_by_severity_counts_correctly():
    findings = [_finding(Severity.CRITICAL), _finding(Severity.CRITICAL), _finding(Severity.LOW)]
    summary = summarize_by_severity(findings)
    assert summary["CRITICAL"] == 2
    assert summary["LOW"] == 1
    assert summary["HIGH"] == 0
