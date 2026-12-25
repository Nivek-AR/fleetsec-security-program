#!/usr/bin/env python3
"""P3 / V-13 regression: every open-redirect bypass variant must be rejected and legitimate
internal paths must keep working on FleetSec.Api.Secure.

The query string is sent verbatim (raw) so each case controls exactly what the server receives.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from common import http  # noqa: E402

# (label, raw query string sent to the server)
REJECTED = [
    ("backslash after slash (server-decoded)", "next=/%5Cevil.example"),
    ("backslash double-encoded", "next=/%255Cevil.example"),
    ("two backslashes", "next=%5C%5Cevil.example"),
    ("raw backslashes", "next=\\\\evil.example"),
    ("protocol-relative //", "next=//evil.example"),
    ("triple slash ///", "next=///evil.example"),
    ("encoded slash pair %2f", "next=/%252Fevil.example"),
    ("plain %2F pair", "next=/%2Fevil.example"),
    ("encoded tab %09", "next=/%2509/evil.example"),
    ("plain tab %09", "next=/%09/evil.example"),
    ("raw tab", "next=/%09/evil.example"),
    ("absolute https URL", "next=https%3A%2F%2Fevil.example%2Fphish"),
    ("absolute http URL raw", "next=http://evil.example/x"),
    ("javascript scheme", "next=javascript%3Aalert(1)"),
    ("javascript scheme raw", "next=javascript:alert(1)"),
    ("data scheme", "next=data%3Atext%2Fhtml%2C%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
    ("dot-dot with double slash", "next=/..//evil.example"),
    ("encoded dot-dot", "next=/%252e%252e/evil.example"),
    ("scheme-relative with backslash", "next=%2F%5Cevil.example"),
]

ALLOWED = [
    ("internal api path", "next=/api/v1/health", "/api/v1/health"),
    ("internal app path", "next=/fleet/vehicles/FLT001", "/fleet/vehicles/FLT001"),
    ("internal path with query", "next=%2Fdashboard%3Ftab%3D1", "/dashboard?tab=1"),
    ("default when next is absent", "", "/"),
    ("default when next is empty", "next=", "/"),
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18002")
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()
    base = args.base_url.rstrip("/")

    results = []
    failures = 0

    for label, query in REJECTED:
        url = f"{base}/api/v1/auth/redirect" + (f"?{query}" if query else "")
        response = http("GET", url)
        ok = response.status == 400 and (response.json() or {}).get("error") == "invalid_redirect"
        if not ok:
            failures += 1
        results.append(
            {
                "case": f"rejected: {label}",
                "ok": ok,
                "detail": f"HTTP {response.status} location={response.headers.get('location', '')!r}",
            }
        )

    for label, query, expected in ALLOWED:
        url = f"{base}/api/v1/auth/redirect" + (f"?{query}" if query else "")
        response = http("GET", url)
        location = response.headers.get("location", "")
        ok = response.status == 302 and location == expected
        if not ok:
            failures += 1
        results.append(
            {
                "case": f"allowed: {label}",
                "ok": ok,
                "detail": f"HTTP {response.status} location={location!r} expected={expected!r}",
            }
        )

    print(f"{'Caso':<54}{'Resultado':<10}Detalle")
    print("-" * 120)
    for item in results:
        print(f"{item['case']:<54}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"V-13 redirect regression FAILED: {failures} of {len(results)}")
        return 1
    print(f"V-13 redirect regression PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
