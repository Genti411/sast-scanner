"""Walk a directory, run the AST rules on Python files and the secret rules on
all text files, and collect findings."""
from __future__ import annotations

import os

from .ast_rules import scan_python
from .secrets import scan_secrets

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}
MAX_BYTES = 1_000_000


def _read_text(path: str) -> str | None:
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as fh:
            raw = fh.read()
        if b"\x00" in raw:           # binary file
            return None
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def scan_path(root: str) -> list[dict]:
    findings: list[dict] = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            full = os.path.join(dirpath, name)
            text = _read_text(full)
            if text is None:
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if name.endswith(".py"):
                for f in scan_python(text):
                    findings.append({**f, "file": rel, "category": "code"})
            for f in scan_secrets(text):
                findings.append({**f, "file": rel, "category": "secret"})
    findings.sort(key=lambda f: (f["file"], f["line"]))
    return findings
