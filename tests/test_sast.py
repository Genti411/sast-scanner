import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sast.ast_rules import scan_python
from sast.scanner import scan_path
from sast.secrets import scan_secrets

FIXTURES = str(ROOT / "tests" / "fixtures")


def test_ast_rules_flag_vulnerable_code():
    src = (Path(FIXTURES) / "vuln_code.py").read_text(encoding="utf-8")
    rules = {f["rule"] for f in scan_python(src)}
    for expected in {"dangerous-eval", "command-injection", "sql-injection",
                     "unsafe-deserialization", "weak-hash"}:
        assert expected in rules, f"missed {expected}"


def test_ast_rules_do_not_flag_safe_code():
    safe = "cursor.execute('SELECT 1 WHERE id = ?', (x,))\nimport hashlib\nhashlib.sha256(b'x')\n"
    assert scan_python(safe) == []


def test_secret_patterns_runtime_constructed():
    # Built at runtime so no real-looking tokens are committed to the repo.
    assert any(f["rule"] == "aws-access-key"
               for f in scan_secrets("key=AKIA" + "ABCDEFGHIJKLMNOP"))
    assert any(f["rule"] == "github-token"
               for f in scan_secrets("token = ghp_" + "a" * 36))
    assert any(f["rule"] == "private-key"
               for f in scan_secrets("-----BEGIN RSA PRIVATE KEY-----"))
    assert any(f["rule"] == "generic-secret"
               for f in scan_secrets('password = "hunter2longvalue"'))


def test_no_false_positive_on_clean_text():
    assert scan_secrets("just some normal config\nname = bob\n") == []


def test_scan_path_finds_code_and_secrets():
    findings = scan_path(FIXTURES)
    cats = {f["category"] for f in findings}
    assert "code" in cats and "secret" in cats
    files = {f["file"] for f in findings}
    assert any(f.endswith("vuln_code.py") for f in files)
    assert any(f.endswith("config.env") for f in files)
