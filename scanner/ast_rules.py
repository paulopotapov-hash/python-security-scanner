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
        self.generic_visit(node)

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
