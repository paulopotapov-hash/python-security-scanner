"""Motor principal: percorre um projeto, aplica todas as regras, agrega os resultados."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from scanner.ast_rules import scan_source
from scanner.findings import Finding
from scanner.scoring import compute_score, summarize_by_severity
from scanner.text_rules import scan_text

IGNORED_DIRS = {".git", "venv", ".venv", "__pycache__", "node_modules", "env", "site-packages"}
MAX_FILE_SIZE_BYTES = 2_000_000  # ignora ficheiros anormalmente grandes (provavelmente gerados/dados)


@dataclass
class ScanReport:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    score: int = 100

    def by_severity(self) -> dict[str, int]:
        return summarize_by_severity(self.findings)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: f.sort_key())


def find_python_files(root: Path) -> list[Path]:
    files = []
    for path in root.rglob("*.py"):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        files.append(path)
    return files


def scan_project(root: str | Path) -> ScanReport:
    root = Path(root)
    report = ScanReport()

    for py_file in find_python_files(root):
        if py_file.stat().st_size > MAX_FILE_SIZE_BYTES:
            report.files_skipped += 1
            continue
        try:
            source = py_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            report.files_skipped += 1
            continue

        rel_path = str(py_file.relative_to(root))
        report.findings.extend(scan_source(rel_path, source))
        report.findings.extend(scan_text(rel_path, source))
        report.files_scanned += 1

    report.score = compute_score(report.findings)
    return report
