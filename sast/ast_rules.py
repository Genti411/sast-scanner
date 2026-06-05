"""AST-based static analysis for insecure Python patterns.

Walks the parsed syntax tree and flags dangerous calls. Working on the AST (not
regex) means we understand structure — e.g. a SQL query built with an f-string
vs. a parameterized call.
"""
from __future__ import annotations

import ast


def _func_name(node: ast.AST) -> str:
    """Best-effort dotted name of a call target, e.g. 'os.system', 'cursor.execute'."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_func_name(node.value)}.{node.attr}" if isinstance(
            node.value, (ast.Name, ast.Attribute)) else node.attr
    return ""


def _is_dynamic_string(node: ast.AST) -> bool:
    """True if a string is built dynamically (f-string, % format, + concat, .format)."""
    if isinstance(node, ast.JoinedStr):                       # f"... {x} ..."
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr == "format":
        return True
    return False


class _Visitor(ast.NodeVisitor):
    def __init__(self):
        self.findings: list[dict] = []

    def _add(self, node, rule, severity, message):
        self.findings.append({"rule": rule, "severity": severity,
                              "line": node.lineno, "message": message})

    def visit_Call(self, node: ast.Call):
        name = _func_name(node.func)

        if name in ("eval", "exec"):
            self._add(node, "dangerous-eval", "high",
                      f"use of {name}() executes arbitrary code")

        if name == "os.system":
            self._add(node, "command-injection", "high",
                      "os.system() runs a shell command; prefer subprocess without shell")

        if name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) \
                        and kw.value.value is True:
                    self._add(node, "command-injection", "high",
                              "subprocess called with shell=True")

        if name.endswith(".execute") and node.args and _is_dynamic_string(node.args[0]):
            self._add(node, "sql-injection", "high",
                      "SQL query built from a dynamic string; use parameterized queries")

        if name in ("yaml.load",) and not any(kw.arg == "Loader" for kw in node.keywords):
            self._add(node, "unsafe-deserialization", "medium",
                      "yaml.load() without SafeLoader can execute code; use yaml.safe_load")

        if name in ("pickle.load", "pickle.loads"):
            self._add(node, "unsafe-deserialization", "medium",
                      "pickle deserialization of untrusted data is unsafe")

        if name in ("hashlib.md5", "hashlib.sha1"):
            self._add(node, "weak-hash", "low",
                      f"{name.split('.')[-1]} is cryptographically weak")

        self.generic_visit(node)


def scan_python(source: str) -> list[dict]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    v = _Visitor()
    v.visit(tree)
    return v.findings
