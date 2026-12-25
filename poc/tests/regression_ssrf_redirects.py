#!/usr/bin/env python3
"""P4 / V-03 regression: FleetSec.Api.Secure must validate every redirect hop of the diagnostics
fetch and must not return internal exception text.

The allowlisted host diag-sim exposes /redirect?to=<url> (a realistic open redirector on an
allowlisted host). Every destination below must be rejected; an allowed redirect must be followed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import quote, urlencode

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from common import http  # noqa: E402

DIAG_ORIGIN = "http://diag-sim:8080"

REDIRECT_DESTINATIONS = [
    ("metadata-sim", "http://metadata-sim:8082/latest/meta-data/iam/security-credentials/fleetsec-lab-role"),
    ("loopback 127.0.0.1", "http://127.0.0.1:8080/api/v1/health"),
    ("loopback hostname", "http://localhost:8080/api/v1/health"),
    ("private IP 10.0.0.5", "http://10.0.0.5/x"),
    ("private IP 192.168.1.10", "http://192.168.1.10/x"),
    ("link-local 169.254.169.254", "http://169.254.169.254/latest/meta-data/"),
    ("IPv6 metadata fd00:ec2::254", "http://[fd00:ec2::254]/latest/meta-data/"),
    ("IPv4-mapped metadata ::ffff:169.254.169.254", "http://[::ffff:169.254.169.254]/latest/meta-data/"),
    ("fleetpay internal", "http://fleetpay-sim:8081/internal/config"),
    ("external not allowed", "http://evil.example/x"),
    ("external allowlisted-lookalike", "http://diag-sim.evil.example/x"),
    ("non-http scheme", "file:///etc/passwd"),
    ("gopher scheme", "gopher://diag-sim:8080/_x"),
]

DIRECT_REJECTED = [
    "file:///etc/passwd",
    "gopher://diag-sim:8080/_x",
    "http://diag-sim@evil.example/x",
    "http://localhost:8080/status",
    "http://127.0.0.1:8080/status",
    "http://[::1]:8080/status",
    "http://10.0.0.5/status",
    "http://[fd00:ec2::254]/latest/meta-data/",
    "http://[::ffff:169.254.169.254]/latest/meta-data/",
    "http://[::ffff:127.0.0.1]/x",
    "http://[::ffff:10.0.0.1]/x",
    "http://100.64.0.1/x",
    "http://224.0.0.1/x",
    "http://[fc00::1]/x",
    "http://[fe80::1]/x",
    "http://0.0.0.0/x",
    "http://fleetpay-sim:8081/internal/config",
    "http://metadata-sim:8082/latest/meta-data/iam/security-credentials/fleetsec-lab-role",
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18002")
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()
    base = args.base_url.rstrip("/")
    token = ""
    login = http(
        "POST",
        base + "/api/v1/auth/login",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": "conductor.demo", "password": "FleetSec!Demo2026"}),
    )
    if login.status == 200:
        token = (login.json() or {}).get("access_token", "")
    headers = {"Authorization": f"Bearer {token}"} if token else {}

    results = []
    failures = 0

    def record(case, ok, detail):
        nonlocal failures
        if not ok:
            failures += 1
        results.append({"case": case, "ok": ok, "detail": detail})

    for label, destination in REDIRECT_DESTINATIONS:
        redirector = f"{DIAG_ORIGIN}/redirect?" + urlencode({"to": destination})
        url = base + "/api/v1/diagnostics/fetch?url=" + quote(redirector, safe="")
        response = http("GET", url, headers=headers)
        body = response.body or ""
        blocked = response.status == 400 and (response.json() or {}).get("error") == "url_not_allowed"
        leaked = "metadata-sim" in body and "AccessKeyId" in body
        ok = blocked and not leaked
        record(f"redirect to {label} rejected", ok, f"HTTP {response.status} body={body[:100]}")

    for destination in DIRECT_REJECTED:
        url = base + "/api/v1/diagnostics/fetch?url=" + quote(destination, safe="")
        response = http("GET", url, headers=headers)
        ok = response.status == 400 and (response.json() or {}).get("error") == "url_not_allowed"
        record(f"direct target rejected: {destination[:48]}", ok, f"HTTP {response.status}")

    # Allowed redirect (same allowlisted host) must still be followed.
    redirector = f"{DIAG_ORIGIN}/redirect?to=/status"
    url = base + "/api/v1/diagnostics/fetch?url=" + quote(redirector, safe="")
    response = http("GET", url, headers=headers)
    data = response.json() or {}
    ok = response.status == 200 and "ok" in str(data.get("body", ""))
    record("allowed redirect (diag-sim -> /status) is followed", ok, f"HTTP {response.status} body={str(data.get('body'))[:80]}")

    # Plain allowed request still works.
    url = base + "/api/v1/diagnostics/fetch?url=" + quote(DIAG_ORIGIN + "/status", safe="")
    response = http("GET", url, headers=headers)
    ok = response.status == 200 and "ok" in response.body
    record("allowed host direct request still works", ok, f"HTTP {response.status}")

    # Upstream transport failure: generic 502, no exception text.
    url = base + "/api/v1/diagnostics/fetch?url=" + quote("http://diag-sim:9999/closed-port", safe="")
    response = http("GET", url, headers=headers)
    data = response.json() or {}
    body_lower = response.body.lower()
    leaked = any(token in body_lower for token in ("exception", "stack", "refused", "socket", "   at ", "diag-sim"))
    ok = response.status == 502 and data.get("error") == "fetch_failed" and "message" not in data and not leaked
    record("upstream failure returns generic 502 without internals", ok, f"HTTP {response.status} body={response.body[:120]}")

    print(f"{'Caso':<62}{'Resultado':<10}Detalle")
    print("-" * 130)
    for item in results:
        print(f"{item['case']:<62}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"V-03 redirect regression FAILED: {failures} of {len(results)}")
        return 1
    print(f"V-03 redirect regression PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
