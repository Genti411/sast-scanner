"""CLI: scan a path and report findings. Exits non-zero if any are found, so it
works as a CI gate (fail the build on insecure code or leaked secrets)."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from .scanner import scan_path

SEV_ORDER = {"high": 0, "medium": 1, "low": 2}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="sast", description="SAST + secrets scanner")
    p.add_argument("path")
    p.add_argument("--json", action="store_true", help="emit JSON")
    args = p.parse_args(argv)

    findings = scan_path(args.path)
    findings.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))

    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for f in findings:
            print(f"[{f['severity']:6}] {f['rule']:22} {f['file']}:{f['line']}  {f['message']}")
        counts = Counter(f["severity"] for f in findings)
        print(f"\n{len(findings)} finding(s): "
              f"{counts.get('high',0)} high, {counts.get('medium',0)} medium, "
              f"{counts.get('low',0)} low")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
