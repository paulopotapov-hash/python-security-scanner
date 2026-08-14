"""
Testes para a análise de fluxo de dados intraprocedural (taint tracking)
aplicada à deteção de SQL injection via variável intermédia — o caso que
o README documentava como limitação conhecida antes desta funcionalidade:

    query = f"SELECT * FROM users WHERE id={user_id}"
    cursor.execute(query)   # antes: não detetado. agora: detetado.

Âmbito assumido e testado explicitamente (para não prometer mais do que a
análise realmente cobre):
- Rastreio é intraprocedural: taint não atravessa fronteiras de função
  chamada (não segue o valor devolvido por uma função).
- Cadeias de várias variáveis são seguidas (a -> b -> c).
- Reatribuição a um literal seguro limpa o taint.
- `+=` propaga taint tal como `=`.
"""
from scanner.ast_rules import scan_source


def _rule_ids(findings):
    return {f.rule_id for f in findings}


def test_detects_sql_injection_via_intermediate_variable():
    code = (
        'user_id = get_request_param("id")\n'
        'query = f"SELECT * FROM users WHERE id={user_id}"\n'
        "cursor.execute(query)\n"
    )
    findings = scan_source("f.py", code)
    assert "sql-injection-risk" in _rule_ids(findings)


def test_detects_sql_injection_via_concatenation_through_variable():
    code = (
        'query = "SELECT * FROM users WHERE id=" + user_id\n'
        "cursor.execute(query)\n"
    )
    findings = scan_source("f.py", code)
    assert "sql-injection-risk" in _rule_ids(findings)


def test_follows_multi_hop_variable_chain():
    code = (
        'a = f"SELECT * FROM users WHERE id={user_id}"\n'
        "b = a\n"
        "c = b\n"
        "cursor.execute(c)\n"
    )
    findings = scan_source("f.py", code)
    assert "sql-injection-risk" in _rule_ids(findings)


def test_reassignment_to_safe_literal_clears_taint():
    code = (
        'query = f"SELECT * FROM users WHERE id={user_id}"\n'
        'query = "SELECT * FROM users WHERE active = 1"\n'  # reatribuído a literal seguro
        "cursor.execute(query)\n"
    )
    findings = scan_source("f.py", code)
    assert "sql-injection-risk" not in _rule_ids(findings)


def test_variable_holding_static_literal_is_not_flagged():
    code = (
        'query = "SELECT * FROM users WHERE active = 1"\n'
        "cursor.execute(query)\n"
    )
    findings = scan_source("f.py", code)
    assert "sql-injection-risk" not in _rule_ids(findings)


def test_augassign_propagates_taint():
    code = (
        'query = "SELECT * FROM users WHERE id="\n'
        "query += user_id\n"
        "cursor.execute(query)\n"
    )
    findings = scan_source("f.py", code)
    assert "sql-injection-risk" in _rule_ids(findings)


def test_augassign_on_already_tainted_variable_stays_tainted():
    code = (
        'query = f"SELECT * FROM users WHERE id={user_id}"\n'
        'query += " ORDER BY name"\n'
        "cursor.execute(query)\n"
    )
    findings = scan_source("f.py", code)
    assert "sql-injection-risk" in _rule_ids(findings)


def test_taint_does_not_leak_across_function_boundaries():
    # `query` tainted dentro de build_query() não deve "contaminar" uma
    # variável de nome igual usada de forma totalmente segura noutra função
    # — âmbitos de função diferentes são isolados (exceto herança de leitura
    # de closures, que este teste não exercita).
    code = (
        "def build_query(user_id):\n"
        '    query = f"SELECT * FROM users WHERE id={user_id}"\n'
        "    return query\n"
        "\n"
        "def other():\n"
        '    query = "SELECT * FROM users WHERE active = 1"\n'
        "    cursor.execute(query)\n"
    )
    findings = scan_source("f.py", code)
    assert "sql-injection-risk" not in _rule_ids(findings)


def test_finding_message_mentions_variable_name_for_indirect_case():
    code = (
        'query = f"SELECT * FROM users WHERE id={user_id}"\n'
        "cursor.execute(query)\n"
    )
    findings = scan_source("f.py", code)
    hit = next(f for f in findings if f.rule_id == "sql-injection-risk")
    assert "query" in hit.message
