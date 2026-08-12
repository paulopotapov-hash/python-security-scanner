"""Testes para as regras baseadas em texto."""
from scanner.text_rules import scan_text


def test_detects_credentials_in_database_url():
    code = 'DATABASE_URL = "postgres://admin:supersecret@db.example.com/mydb"\n'
    findings = scan_text("f.py", code)
    assert any(f.rule_id == "hardcoded-url-credentials" for f in findings)


def test_url_without_credentials_is_not_flagged():
    code = 'DATABASE_URL = "postgres://db.example.com/mydb"\n'
    findings = scan_text("f.py", code)
    assert not any(f.rule_id == "hardcoded-url-credentials" for f in findings)


def test_detects_django_debug_true():
    code = "DEBUG = True\n"
    findings = scan_text("settings.py", code)
    assert any(f.rule_id == "debug-mode-enabled" for f in findings)


def test_django_debug_false_is_not_flagged():
    code = "DEBUG = False\n"
    findings = scan_text("settings.py", code)
    assert not any(f.rule_id == "debug-mode-enabled" for f in findings)


def test_clean_file_produces_no_findings():
    code = "APP_NAME = 'my app'\nVERSION = '1.0'\n"
    findings = scan_text("f.py", code)
    assert findings == []
