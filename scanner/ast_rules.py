"""
Regras de deteção baseadas em AST (Abstract Syntax Tree).

Analisar via AST em vez de regex sobre texto bruto é a diferença entre um
scanner que percebe estrutura de código (chamadas de função, argumentos,
atribuições) e um que só encontra padrões de texto — muito mais propenso a
falsos positivos/negativos. Cada regra é um método de visita da árvore.
"""
from __future__ import annotations

import ast

from scanner.findings import Finding, Severity

# Funções de hashing consideradas fracas para passwords
WEAK_HASH_FUNCTIONS = {"md5", "sha1"}

# Nomes de variável que sugerem que o valor é uma password/segredo
SECRET_NAME_HINTS = {
    "password", "passwd", "pwd", "secret", "api_key", "apikey",
    "token", "access_key", "private_key", "auth_token",
}

DANGEROUS_BUILTINS = {"eval", "exec"}

DESERIALIZATION_RISKS = {
    ("pickle", "loads"), ("pickle", "load"),
    ("yaml", "load"),  # sem Loader=yaml.SafeLoader
}


class SecurityVisitor(ast.NodeVisitor):
    def __init__(self, filename: str, source_lines: list[str]):
        self.filename = filename
        self.source_lines = source_lines
        self.findings: list[Finding] = []
        # Rastreio de taint intraprocedural — pilha de âmbitos (módulo +
        # uma entrada por função aninhada). Cada âmbito mapeia nome de
        # variável -> foi construída dinamicamente (f-string, concatenação,
        # .format(), % formatting) sem passar por um literal seguro depois.
        # Ver `_expr_is_tainted` e `_check_sql_injection` para o porquê.
        self.taint_stack: list[dict[str, bool]] = [{}]

    def _current_scope(self) -> dict[str, bool]:
        return self.taint_stack[-1]

    def _enter_function_scope(self) -> None:
        # Copia superficial em vez de âmbito vazio: aproxima o comportamento
        # de uma closure lendo uma variável tainted definida fora da função
        # (escrever dentro da função não propaga para trás, só a leitura
        # inicial é herdada — suficiente para o caso comum sem tentar
        # modelar closures com precisão total).
        self.taint_stack.append(dict(self._current_scope()))

    def _exit_function_scope(self) -> None:
        self.taint_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._enter_function_scope()
        self.generic_visit(node)
        self._exit_function_scope()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._enter_function_scope()
        self.generic_visit(node)
        self._exit_function_scope()

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.source_lines):
            return self.source_lines[lineno - 1].strip()
        return ""

    def _add(self, rule_id: str, severity: Severity, message: str, node: ast.AST) -> None:
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                message=message,
                file=self.filename,
                line=getattr(node, "lineno", 0),
                snippet=self._snippet(getattr(node, "lineno", 0)),
            )
        )

    # -- Segredos hardcoded (atribuição de string literal a nome sensível) --
    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            name = self._target_name(target)
            if name and self._looks_like_secret_name(name) and self._is_nonempty_string_literal(node.value):
                self._add(
                    "hardcoded-secret",
                    Severity.CRITICAL,
                    f"Possível segredo/credencial em texto simples na variável '{name}'.",
                    node,
                )
            # Propaga taint para deteção de SQL injection via variável
            # intermédia (ver `_check_sql_injection`). Só variáveis simples
            # (ast.Name) são rastreadas — atribuições a atributos/subscript
            # ficam fora de âmbito para manter a análise previsível.
            if isinstance(target, ast.Name):
                self._current_scope()[target.id] = self._expr_is_tainted(node.value)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        # `query += algo` — cobre o padrão comum de construir uma query por
        # partes. `+=`/`%=` sobre strings É concatenação/formatação, o mesmo
        # padrão de risco do caso `BinOp` direto (`_expr_is_tainted` trata
        # qualquer `+`/`%` como tainted independentemente do operando) — por
        # isso o próprio operador já basta para marcar taint, sem exigir que
        # o valor à direita seja também dinâmico.
        if isinstance(node.target, ast.Name):
            was_tainted = self._current_scope().get(node.target.id, False)
            is_dynamic_op = isinstance(node.op, (ast.Add, ast.Mod))
            self._current_scope()[node.target.id] = (
                was_tainted or is_dynamic_op or self._expr_is_tainted(node.value)
            )
        self.generic_visit(node)

    def _expr_is_tainted(self, value: ast.expr) -> bool:
        """
        Verdadeiro se a expressão foi construída dinamicamente de uma forma
        que pode incorporar dados externos: f-string, concatenação com '+',
        '%' formatting, ou `.format(...)`, ou referência a outra variável já
        tainted no âmbito atual. Um literal de string puro não é tainted —
        só a *combinação* com algo dinâmico é que é o risco.
        """
        if isinstance(value, ast.JoinedStr):  # f-string
            return True
        if isinstance(value, ast.BinOp) and isinstance(value.op, (ast.Add, ast.Mod)):
            return True
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "format":
            return True
        if isinstance(value, ast.Name):
            return self._current_scope().get(value.id, False)
        return False

    @staticmethod
    def _target_name(target: ast.expr) -> str | None:
        if isinstance(target, ast.Name):
            return target.id
        if isinstance(target, ast.Attribute):
            return target.attr
        return None

    @staticmethod
    def _looks_like_secret_name(name: str) -> bool:
        lower = name.lower()
        return any(hint in lower for hint in SECRET_NAME_HINTS)

    @staticmethod
    def _is_nonempty_string_literal(value: ast.expr) -> bool:
        return isinstance(value, ast.Constant) and isinstance(value.value, str) and len(value.value) > 0

    # -- Chamadas de função perigosas --
    def visit_Call(self, node: ast.Call) -> None:
        self._check_eval_exec(node)
        self._check_subprocess_shell_true(node)
        self._check_os_system(node)
        self._check_weak_hash(node)
        self._check_sql_injection(node)
        self._check_deserialization(node)
        self._check_debug_mode(node)
        self.generic_visit(node)

    def _check_eval_exec(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Name) and node.func.id in DANGEROUS_BUILTINS:
            self._add(
                "dangerous-builtin",
                Severity.HIGH,
                f"Uso de '{node.func.id}()' — execução de código dinâmico é uma superfície de ataque comum.",
                node,
            )

    def _check_subprocess_shell_true(self, node: ast.Call) -> None:
        func_name = self._call_name(node)
        if func_name in {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output"}:
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        "subprocess-shell-true",
                        Severity.HIGH,
                        f"'{func_name}' com shell=True — risco de injeção de comandos se o input não for controlado.",
                        node,
                    )

    def _check_os_system(self, node: ast.Call) -> None:
        if self._call_name(node) == "os.system":
            self._add(
                "os-system-usage",
                Severity.HIGH,
                "Uso de os.system() — prefira subprocess com lista de argumentos (sem shell=True).",
                node,
            )

    def _check_weak_hash(self, node: ast.Call) -> None:
        func_name = self._call_name(node)
        if func_name in {f"hashlib.{h}" for h in WEAK_HASH_FUNCTIONS}:
            self._add(
                "weak-hash-function",
                Severity.MEDIUM,
                f"Uso de {func_name}() — MD5/SHA1 são inadequados para hashing de passwords "
                f"(usa bcrypt, scrypt, argon2 ou hashlib.pbkdf2_hmac).",
                node,
            )

    def _check_sql_injection(self, node: ast.Call) -> None:
        func_name = self._call_name(node)
        if func_name and func_name.endswith(".execute") and node.args:
            first_arg = node.args[0]
            if isinstance(first_arg, ast.JoinedStr):  # f-string
                self._add(
                    "sql-injection-risk",
                    Severity.HIGH,
                    "Query SQL construída com f-string — risco de SQL injection. Usa parâmetros (?, %s).",
                    node,
                )
            elif isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, ast.Add):
                self._add(
                    "sql-injection-risk",
                    Severity.HIGH,
                    "Query SQL construída por concatenação de strings — risco de SQL injection. Usa parâmetros (?, %s).",
                    node,
                )
            elif isinstance(first_arg, ast.Name) and self._current_scope().get(first_arg.id, False):
                # Análise de fluxo de dados intraprocedural: a query não é
                # construída dinamicamente no próprio argumento da chamada,
                # mas sim numa variável intermédia — ex:
                #   query = f"SELECT * FROM users WHERE id={user_id}"
                #   cursor.execute(query)
                # `self._current_scope()` já sabe que `query` é tainted
                # porque `visit_Assign`/`visit_AugAssign` propagaram isso ao
                # longo da árvore, em ordem de execução, incluindo cadeias
                # de várias variáveis (`a = f"..."; b = a; execute(b)`).
                self._add(
                    "sql-injection-risk",
                    Severity.HIGH,
                    f"Query SQL na variável '{first_arg.id}' foi construída dinamicamente antes desta chamada "
                    f"(f-string, concatenação ou .format()) — risco de SQL injection. Usa parâmetros (?, %s).",
                    node,
                )

    def _check_deserialization(self, node: ast.Call) -> None:
        func_name = self._call_name(node)
        if func_name in {f"{mod}.{fn}" for mod, fn in DESERIALIZATION_RISKS}:
            if func_name.startswith("yaml.load"):
                has_safe_loader = any(
                    kw.arg == "Loader" and isinstance(kw.value, ast.Attribute) and kw.value.attr == "SafeLoader"
                    for kw in node.keywords
                )
                if has_safe_loader:
                    return
                self._add(
                    "unsafe-deserialization",
                    Severity.HIGH,
                    "yaml.load() sem Loader=yaml.SafeLoader pode executar código arbitrário.",
                    node,
                )
            else:
                self._add(
                    "unsafe-deserialization",
                    Severity.HIGH,
                    f"{func_name}() desserializa dados não confiáveis pode executar código arbitrário.",
                    node,
                )

    def _check_debug_mode(self, node: ast.Call) -> None:
        func_name = self._call_name(node)
        if func_name and func_name.endswith(".run"):
            for kw in node.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        "debug-mode-enabled",
                        Severity.MEDIUM,
                        "debug=True numa chamada .run() — nunca deve ir para produção (expõe debugger interativo).",
                        node,
                    )

    @staticmethod
    def _call_name(node: ast.Call) -> str | None:
        """Reconstrói 'modulo.funcao' a partir de node.func, quando possível."""
        func = node.func
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            parts = []
            current: ast.expr = func
            while isinstance(current, ast.Attribute):
                parts.append(current.attr)
                current = current.value
            if isinstance(current, ast.Name):
                parts.append(current.id)
                return ".".join(reversed(parts))
        return None


def scan_source(filename: str, source_code: str) -> list[Finding]:
    """Analisa um único ficheiro Python e devolve os problemas encontrados.
    Ficheiros com erros de sintaxe são ignorados de forma segura (devolve lista vazia)."""
    try:
        tree = ast.parse(source_code, filename=filename)
    except SyntaxError:
        return []
    visitor = SecurityVisitor(filename, source_code.splitlines())
    visitor.visit(tree)
    return visitor.findings
