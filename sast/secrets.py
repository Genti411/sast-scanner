"""Regex-based hardcoded-secret detection.

Catches both provider-specific tokens (AWS, GitHub, Slack, private keys) and a
generic `keyword = "value"` assignment of credentials. Designed to run over any
text file, not just Python.
"""
from __future__ import annotations

import re

PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("aws-access-key", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", "high", re.compile(r"\bghp_[0-9A-Za-z]{36}\b")),
    ("slack-token", "high", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("private-key", "high", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("generic-secret", "medium", re.compile(
        r"""(?ix)
        (?:api[_-]?key|secret|token|passwd|password|access[_-]?key)
        \s*[:=]\s*
        ['"][^'"\s]{8,}['"]
        """)),
]


def scan_secrets(text: str) -> list[dict]:
    findings = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule, severity, pat in PATTERNS:
            if pat.search(line):
                findings.append({"rule": rule, "severity": severity,
                                 "line": lineno, "message": f"possible {rule}"})
    return findings
