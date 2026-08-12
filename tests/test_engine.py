"""Testes de integração — o motor completo a analisar uma pasta de projeto real."""
from pathlib import Path

from scanner.engine import find_python_files, scan_project


def test_scans_multiple_files(tmp_path: Path):
    (tmp_path / "a.py").write_text('password = "secret123"\n')
    (tmp_path / "b.py").write_text("def clean():\n    return 42\n")

    report = scan_project(tmp_path)
    assert report.files_scanned == 2
    assert any(f.file == "a.py" for f in report.findings)


def test_ignores_venv_and_git_directories(tmp_path: Path):
    (tmp_path / "venv").mkdir()
    (tmp_path / "venv" / "lib.py").write_text('password = "should_be_ignored"\n')
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "hook.py").write_text('password = "also_ignored"\n')
    (tmp_path / "app.py").write_text("x = 1\n")

    report = scan_project(tmp_path)
    files = find_python_files(tmp_path)
    names = {f.name for f in files}
    assert "app.py" in names
    assert "lib.py" not in names
    assert "hook.py" not in names


def test_clean_project_scores_100(tmp_path: Path):
    (tmp_path / "app.py").write_text("def add(a, b):\n    return a + b\n")
    report = scan_project(tmp_path)
    assert report.score == 100
    assert report.findings == []


def test_project_with_multiple_issues_has_lower_score(tmp_path: Path):
    (tmp_path / "app.py").write_text(
        'password = "secret123"\n'
        "import os\n"
        "os.system('rm -rf ' + user_input)\n"
    )
    report = scan_project(tmp_path)
    assert report.score < 100
    assert len(report.findings) >= 2


def test_empty_directory_scores_100(tmp_path: Path):
    report = scan_project(tmp_path)
    assert report.files_scanned == 0
    assert report.score == 100


def test_directory_with_syntax_error_does_not_crash(tmp_path: Path):
    (tmp_path / "broken.py").write_text("def f(:\n  invalid")
    (tmp_path / "ok.py").write_text("x = 1\n")

    report = scan_project(tmp_path)
    assert report.files_scanned == 2  # ambos contam como "analisados", mas o quebrado não gera findings
