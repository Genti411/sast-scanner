# SAST + Secrets Scanner

A lightweight **application security** static analyzer: it walks a codebase,
flags insecure Python patterns via the **AST**, and detects hardcoded secrets via
pattern matching — then exits non-zero so it can gate CI. Pure standard library,
no dependencies.

| Area | What's shown |
|------|--------------|
| **Application security / SAST** | static detection of injection, unsafe deserialization, weak crypto |
| **Secure code review** | AST analysis (structure-aware, not just grep) |
| **DevSecOps** | secrets detection + a CI-gating exit code |

## What it detects

**Code (Python AST):**
| Rule | Example |
|------|---------|
| `dangerous-eval` | `eval(user_input)` / `exec(...)` |
| `command-injection` | `os.system(...)`, `subprocess.run(..., shell=True)` |
| `sql-injection` | `cursor.execute(f"... {x} ...")` (dynamic query string) |
| `unsafe-deserialization` | `yaml.load(...)` without SafeLoader, `pickle.loads(...)` |
| `weak-hash` | `hashlib.md5(...)`, `hashlib.sha1(...)` |

It is structure-aware: a **parameterized** `cursor.execute("... ?", (x,))` is *not*
flagged, while an f-string query is.

**Secrets (any text file):** AWS access keys, GitHub/Slack tokens, PEM private
keys, and generic `password/api_key = "..."` assignments.

## Run

```bash
docker build -t sast-scanner .
docker run --rm -v "$PWD:/src" sast-scanner /src           # scan a repo
docker run --rm -v "$PWD:/src" sast-scanner /src --json    # machine-readable
```

Locally: `python -m sast.cli <path>`. Exit code is non-zero when findings exist.

Example (scanning the bundled fixtures):

```
[high  ] dangerous-eval         tests/fixtures/vuln_code.py:11  use of eval() executes arbitrary code
[high  ] sql-injection          tests/fixtures/vuln_code.py:15  SQL query built from a dynamic string; use parameterized queries
[medium] generic-secret         tests/fixtures/config.env:4     possible generic-secret
```

## Tests

```bash
python -m pytest          # no deps beyond pytest
```

## Layout

```
sast/ast_rules.py   AST visitor for insecure code patterns
sast/secrets.py     regex secret detectors (provider + generic)
sast/scanner.py     directory walker -> findings
sast/cli.py         text/JSON output, CI-gating exit code
tests/fixtures/     intentionally insecure sample files
```
