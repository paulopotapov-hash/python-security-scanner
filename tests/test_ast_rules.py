"""Testes para as regras baseadas em AST — cobrem deteção E ausência de falsos positivos."""
from scanner.ast_rules import scan_source
from scanner.findings import Severity


def _rule_ids(findings):
    return {f.rule_id for f in findings}


def test_detects_hardcoded_password():
    code = 'password = "hunter2"\n'
    findings = scan_source("f.py", code)
    assert "hardcoded-secret" in _rule_ids(findings)
    assert findings[0].severity == Severity.CRITICAL


def test_detects_hardcoded_api_key():
    code = 'API_KEY = "sk-1234567890abcdef"\n'
    findings = scan_source("f.py", code)
    assert "hardcoded-secret" in _rule_ids(findings)


def test_does_not_flag_empty_string_assignment():
    code = 'password = ""\n'
    findings = scan_source("f.py", code)
    assert "hardcoded-secret" not in _rule_ids(findings)


def test_does_not_flag_non_secret_variable_names():
    code = 'username = "admin"\ncolor = "blue"\n'
    findings = scan_source("f.py", code)
    assert "hardcoded-secret" not in _rule_ids(findings)


def test_password_from_env_var_is_not_flagged():
    code = 'import os\npassword = os.environ["DB_PASSWORD"]\n'
    findings = scan_source("f.py", code)
    assert "hardcoded-secret" not in _rule_ids(findings)


def test_detects_eval_usage():
    code = "result = eval(user_input)\n"
    findings = scan_source("f.py", code)
    assert "dangerous-builtin" in _rule_ids(findings)


def test_detects_subprocess_shell_true():
    code = "import subprocess\nsubprocess.run(cmd, shell=True)\n"
    findings = scan_source("f.py", code)
    assert "subprocess-shell-true" in _rule_ids(findings)


def test_subprocess_without_shell_true_is_not_flagged():
    code = "import subprocess\nsubprocess.run(['ls', '-la'])\n"
    findings = scan_source("f.py", code)
    assert "subprocess-shell-true" not in _rule_ids(findings)


def test_detects_os_system():
    code = "import os\nos.system('ls ' + user_input)\n"
    findings = scan_source("f.py", code)
    assert "os-system-usage" in _rule_ids(findings)


def test_detects_weak_hash_md5():
    code = "import hashlib\nh = hashlib.md5(password.encode())\n"
    findings = scan_source("f.py", code)
    assert "weak-hash-function" in _rule_ids(findings)


def test_sha256_is_not_flagged_as_weak():
    code = "import hashlib\nh = hashlib.sha256(data)\n"
    findings = scan_source("f.py", code)
    assert "weak-hash-function" not in _rule_ids(findings)


def test_detects_sql_injection_via_fstring():
    code = 'cursor.execute(f"SELECT * FROM users WHERE id={user_id}")\n'
    findings = scan_source("f.py", code)
    assert "sql-injection-risk" in _rule_ids(findings)


def test_detects_sql_injection_via_concatenation():
    code = 'cursor.execute("SELECT * FROM users WHERE id=" + user_id)\n'
    findings = scan_source("f.py", code)
    assert "sql-injection-risk" in _rule_ids(findings)


def test_parameterized_query_is_not_flagged():
    code = 'cursor.execute("SELECT * FROM users WHERE id=?", (user_id,))\n'
    findings = scan_source("f.py", code)
    assert "sql-injection-risk" not in _rule_ids(findings)


def test_detects_pickle_loads():
    code = "import pickle\ndata = pickle.loads(untrusted_bytes)\n"
    findings = scan_source("f.py", code)
    assert "unsafe-deserialization" in _rule_ids(findings)


def test_detects_yaml_load_without_safe_loader():
    code = "import yaml\nconfig = yaml.load(untrusted_stream)\n"
    findings = scan_source("f.py", code)
    assert "unsafe-deserialization" in _rule_ids(findings)


def test_yaml_load_with_safe_loader_is_not_flagged():
    code = "import yaml\nconfig = yaml.load(stream, Loader=yaml.SafeLoader)\n"
    findings = scan_source("f.py", code)
    assert "unsafe-deserialization" not in _rule_ids(findings)


def test_detects_flask_debug_true():
    code = "app.run(debug=True)\n"
    findings = scan_source("f.py", code)
    assert "debug-mode-enabled" in _rule_ids(findings)


def test_flask_debug_false_is_not_flagged():
    code = "app.run(debug=False)\n"
    findings = scan_source("f.py", code)
    assert "debug-mode-enabled" not in _rule_ids(findings)


def test_clean_code_produces_no_findings():
    code = """
import hashlib

def greet(name: str) -> str:
    return f"Hello, {name}!"

def hash_data(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
"""
    findings = scan_source("f.py", code)
    assert findings == []


def test_syntax_error_returns_empty_list_instead_of_crashing():
    code = "def broken(:\n  not valid python at all"
    findings = scan_source("f.py", code)
    assert findings == []


def test_finding_includes_line_number_and_snippet():
    code = 'x = 1\npassword = "secret123"\n'
    findings = scan_source("f.py", code)
    hit = next(f for f in findings if f.rule_id == "hardcoded-secret")
    assert hit.line == 2
    assert "secret123" in hit.snippet
