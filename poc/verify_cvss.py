#!/usr/bin/env python3
"""Validate every CVSS v3.1 vector in poc/vectors.json against its reference score."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cvss31  # noqa: E402

VECTORS = Path(__file__).resolve().parent / "vectors.json"


def main() -> int:
    data = json.loads(VECTORS.read_text(encoding="utf-8"))
    failures = 0
    print(f"{'ID':<6}{'CWE':<10}{'Vector':<58}{'Score':>7}{'Ref':>7}{'Severity':>10}  Result")
    for finding in data["findings"]:
        computed = cvss31.score(finding["vector"])
        reference = float(finding["reference_score"])
        ok = f"{computed:.1f}" == f"{reference:.1f}"
        if not ok:
            failures += 1
        print(
            f"{finding['id']:<6}{finding['cwe']:<10}{finding['vector']:<58}"
            f"{computed:>7.1f}{reference:>7.1f}{cvss31.severity(computed):>10}  {'PASS' if ok else 'FAIL'}"
        )
    print()
    if failures:
        print(f"CVSS validation FAILED: {failures} vector(s) do not match the reference score")
        return 1
    print(f"CVSS validation PASS: {len(data['findings'])} vectors match their reference score")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
