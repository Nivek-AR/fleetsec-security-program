#!/usr/bin/env python3
"""P6 / V-08 regression over the real application logs (docker compose logs):

- FleetSec.Api.Secure logs only non-sensitive identifiers (driver_id) at TRACE..ERROR and never
  contains personal data (name, document, email, phone).
- FleetSec.Api.Vulnerable still writes the same personal data at all five levels, which proves
  that this check detects a real leak when one exists.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))

from common import SEED_PASSWORD, http  # noqa: E402

LEVELS = ("TRACE", "DEBUG", "INFO", "WARN", "ERROR")
PII = {
    "email": "ana.torres@example.test",
    "document": "1000000001",
    "phone": "+573000000001",
    "name": "Ana Torres (ficticio)",
}


def compose_logs(service: str) -> str:
    result = subprocess.run(
        ["docker", "compose", "logs", "--no-log-prefix", service],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )
    return result.stdout + result.stderr


def driver_token(base_url: str) -> str:
    response = http(
        "POST",
        base_url.rstrip("/") + "/api/v1/auth/login",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": "conductor.demo", "password": SEED_PASSWORD}),
    )
    return (response.json() or {}).get("access_token", "") if response.status == 200 else ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--secure-url", default="http://127.0.0.1:18002")
    parser.add_argument("--vulnerable-url", default="http://127.0.0.1:18001")
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()

    # Trigger one legitimate read of driver 1 on both applications.
    for base in (args.secure_url, args.vulnerable_url):
        token = driver_token(base)
        http("GET", base.rstrip("/") + "/api/v1/drivers/1", headers={"Authorization": f"Bearer {token}"})

    secure_log = compose_logs("secure")
    vulnerable_log = compose_logs("vulnerable")

    results = []
    failures = 0

    def record(case: str, ok: bool, detail: str) -> None:
        nonlocal failures
        if not ok:
            failures += 1
        results.append({"case": case, "ok": ok, "detail": detail})

    secure_lines = secure_log.splitlines()
    for level in LEVELS:
        matching = [line for line in secure_lines if f"driver.access level={level}" in line]
        has_identifier = any("driver_id=1" in line for line in matching)
        leaks = [value for value in PII.values() if any(value in line for line in matching)]
        record(
            f"Secure logs driver_id at {level} without personal data",
            bool(matching) and has_identifier and not leaks,
            f"lines={len(matching)} identifier={has_identifier} leaks={leaks}",
        )

    secure_leaks = {label: value for label, value in PII.items() if value in secure_log}
    record(
        "Secure log contains no personal data anywhere",
        not secure_leaks,
        f"leaked={list(secure_leaks) or 'none'}",
    )
    record(
        "Secure log never builds PII field payloads",
        not any(marker in secure_log for marker in ('"full_name"', '"document"', '"phone"')),
        "no full_name/document/phone payload markers",
    )

    for level in LEVELS:
        matching = [line for line in vulnerable_log.splitlines() if f"driver.access level={level}" in line]
        leaks = [value for value in PII.values() if any(value in line for line in matching)]
        record(
            f"Vulnerable still leaks personal data at {level} (contrast)",
            bool(matching) and len(leaks) >= 2,
            f"lines={len(matching)} leaked_fields={len(leaks)}",
        )

    print(f"{'Caso':<62}{'Resultado':<10}Detalle")
    print("-" * 130)
    for item in results:
        print(f"{item['case']:<62}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"V-08 logging regression FAILED: {failures} of {len(results)}")
        return 1
    print(f"V-08 logging regression PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
