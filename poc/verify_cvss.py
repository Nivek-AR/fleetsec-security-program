#!/usr/bin/env python3
"""Validate every independent CVSS v3.1 vector in poc/vectors.json against its declared score.

Each finding is scored on its own from the real code; when the independent score differs from the
take-home PDF reference the difference is printed (and explained in docs/findings.md).
"""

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
    differences = 0
    print(
        f"{'ID':<6}{'Vector':<56}{'Score':>7}{'PDF ref':>9}{'Severity':>10}  {'Declared':<10}PDF diff"
    )
    print("-" * 120)
    for finding in data["findings"]:
        computed = cvss31.score(finding["vector"])
        declared = float(finding["score"])
        pdf_ref = finding.get("pdf_reference_score")
        ok = f"{computed:.1f}" == f"{declared:.1f}"
        if not ok:
            failures += 1
        diff = ""
        if pdf_ref is None:
            diff = "n/a (bonus)"
        elif f"{computed:.1f}" == f"{float(pdf_ref):.1f}":
            diff = "matches"
        else:
            differences += 1
            diff = f"differs (PDF {float(pdf_ref):.1f})"
        pdf_column = "n/a" if pdf_ref is None else f"{float(pdf_ref):.1f}"
        print(
            f"{finding['id']:<6}{finding['vector']:<56}{computed:>7.1f}{pdf_column:>9}"
            f"{cvss31.severity(computed):>10}  {'PASS' if ok else 'FAIL':<10}{diff}"
        )
    print()
    if failures:
        print(f"CVSS validation FAILED: {failures} vector(s) do not match their declared score")
        return 1
    print(
        f"CVSS validation PASS: {len(data['findings'])} independent vectors match their declared score "
        f"({differences} differ from the PDF reference and are explained in docs/findings.md)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
