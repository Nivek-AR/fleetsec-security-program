#!/usr/bin/env python3
"""Point 2 / V-10 Zoned credential regression.

Proves from inside/against the lab:
- the synthetic literal is still in FleetSec.Api.Vulnerable/FleetPay.cs;
- it is extracted and accepted (200) by the FleetPay simulation of the vulnerable zone;
- FleetSec.Api.Secure contains no literal;
- the secure-zone broker image/container contains no literal and generates an independent
  FleetPay credential (broker credential != vulnerable credential);
- the secure-zone sim rejects the vulnerable credential (401) and accepts the broker credential;
- the vulnerable-zone sim rejects the broker credential (401);
- a single Gitleaks allowlist exception is limited to that value and that source file
  (verified separately by the gitleaks path probe step in run-evidence.sh).
No credential value is printed into evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from common import SEED_PASSWORD, http  # noqa: E402
from lab_broker_probe import probe_inside_container  # noqa: E402

PATTERN = re.compile(r"fpk_live_[0-9a-f]{32}")


def run(cmd: list[str], timeout: int = 60, input_bytes: bytes | None = None):
    return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, timeout=timeout, input=input_bytes)


def http_via_exec(container: str, port: int, key: str) -> int | None:
    script = f'''KEY='{key}'
exec 3<>/dev/tcp/127.0.0.1/{port} || exit 90
printf 'GET /v1/payouts/summary HTTP/1.1\\r\\nHost: fleetpay-sim\\r\\nX-Api-Key: %s\\r\\nConnection: close\\r\\n\\r\\n' "$KEY" >&3
timeout 5 sed -n '1p' <&3 | tr -d '\\r'
'''
    proc = subprocess.run(
        ["docker", "exec", "-i", container, "bash", "-s"],
        input=script.encode("utf-8"),
        capture_output=True,
        timeout=30,
    )
    out = proc.stdout.decode("utf-8", "replace").strip()
    parts = out.split()
    if len(parts) >= 2 and parts[0].startswith("HTTP/"):
        try:
            return int(parts[1])
        except ValueError:
            return None
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vulnerable-url", default="http://127.0.0.1:18001")
    parser.add_argument("--secure-url", default="http://127.0.0.1:18002")
    parser.add_argument("--vulnerable-fleetpay-url", default="http://127.0.0.1:18081")
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()

    results: list[dict] = []
    failures = 0

    def record(case: str, ok: bool, detail: str) -> None:
        nonlocal failures
        if not ok:
            failures += 1
        results.append({"case": case, "ok": ok, "detail": detail})

    vuln_file = ROOT / "src" / "FleetSec.Api.Vulnerable" / "FleetPay.cs"
    vuln_matches = PATTERN.findall(vuln_file.read_text(encoding="utf-8"))
    vulnerable_key = vuln_matches[0] if vuln_matches else ""
    fingerprint = hashlib.sha256(vulnerable_key.encode()).hexdigest()[:12] if vulnerable_key else "none"
    record(
        "synthetic credential is still written in FleetSec.Api.Vulnerable/FleetPay.cs",
        len(vuln_matches) == 1 and len(vulnerable_key) == 41,
        f"matches={len(vuln_matches)} file=src/FleetSec.Api.Vulnerable/FleetPay.cs fingerprint={fingerprint}",
    )

    # The host port 18081 must be published by the vulnerable-zone fixed-map edge proxy.
    port_proc = run(["docker", "port", "fleetsec-vulnerable-edge-proxy", "18081/tcp"])
    record(
        "host FleetPay port 18081 is published by the vulnerable-zone edge proxy",
        port_proc.returncode == 0 and "127.0.0.1:18081" in port_proc.stdout.decode("utf-8", "replace"),
        f"mapping={port_proc.stdout.decode('utf-8', 'replace').strip()}",
    )

    response = http(
        "GET",
        args.vulnerable_fleetpay_url.rstrip("/") + "/v1/payouts/summary",
        headers={"X-Api-Key": vulnerable_key},
    )
    data = response.json() or {}
    record(
        "extracted synthetic credential is accepted by the FleetPay simulation of its vulnerable zone",
        response.status == 200 and data.get("currency") == "COP" and data.get("source") == "fleetpay-sim",
        f"HTTP {response.status} currency={data.get('currency')} source={data.get('source')}",
    )

    secure_source_hits = []
    for path in (ROOT / "src" / "FleetSec.Api.Secure").rglob("*.cs"):
        if PATTERN.search(path.read_text(encoding="utf-8", errors="replace")):
            secure_source_hits.append(path.relative_to(ROOT).as_posix())
    record(
        "FleetSec.Api.Secure source contains no synthetic literal",
        not secure_source_hits,
        f"files_with_literal={secure_source_hits or 'none'}",
    )

    broker_source_hits = []
    for path in (ROOT / "lab" / "FleetSec.Secrets").rglob("*.cs"):
        if PATTERN.search(path.read_text(encoding="utf-8", errors="replace")):
            broker_source_hits.append(path.relative_to(ROOT).as_posix())
    record(
        "secure broker source contains no synthetic literal",
        not broker_source_hits,
        f"files_with_literal={broker_source_hits or 'none'}",
    )

    broker_fs = run(
        [
            "docker", "run", "--rm", "--entrypoint", "sh", "fleetsec-lab-secrets-broker:latest", "-c",
            "grep -REl 'fpk_live_[0-9a-f]{32}' /app 2>/dev/null || true",
        ]
    )
    broker_hits = [line for line in broker_fs.stdout.decode("utf-8", "replace").splitlines() if line.strip()]
    record(
        "secure broker image filesystem contains no synthetic literal",
        not broker_hits,
        f"matches={broker_hits or 'none'}",
    )

    # Secure app legitimately uses the broker credential.
    login = http(
        "POST",
        args.secure_url.rstrip("/") + "/api/v1/auth/login",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": "conductor.demo", "password": SEED_PASSWORD}),
    )
    token = (login.json() or {}).get("access_token", "") if login.status == 200 else ""
    payments = http(
        "GET",
        args.secure_url.rstrip("/") + "/api/v1/fleet/payments",
        headers={"Authorization": f"Bearer {token}"} if token else {},
    )
    record(
        "Secure payments flow uses the broker-generated credential (200)",
        payments.status == 200 and (payments.json() or {}).get("upstream_status") == 200,
        f"HTTP {payments.status} upstream_status={(payments.json() or {}).get('upstream_status')}",
    )

    secure_pay = probe_inside_container("fleetsec-secure", "fleetpay-api-key")
    sims_pay = probe_inside_container("fleetsec-sims-secure", "fleetpay-api-key")
    broker_key = secure_pay.body
    record(
        "secure broker generates an independent FleetPay credential (not the vulnerable literal)",
        secure_pay.get_status == 200 and bool(broker_key) and broker_key != vulnerable_key
        and sims_pay.body == broker_key,
        f"broker_get={secure_pay.get_status} different_from_vulnerable={broker_key != vulnerable_key}",
    )

    secure_sim_vuln_key = http_via_exec("fleetsec-sims-secure", 8081, vulnerable_key)
    secure_sim_broker_key = http_via_exec("fleetsec-sims-secure", 8081, broker_key)
    record(
        "secure-zone FleetPay simulation rejects the vulnerable credential (401) and accepts its broker credential (200)",
        secure_sim_vuln_key == 401 and secure_sim_broker_key == 200,
        f"vulnerable_key_http={secure_sim_vuln_key} broker_key_http={secure_sim_broker_key}",
    )

    vuln_sim_broker_key = http(
        "GET",
        args.vulnerable_fleetpay_url.rstrip("/") + "/v1/payouts/summary",
        headers={"X-Api-Key": broker_key},
    )
    record(
        "vulnerable-zone FleetPay simulation rejects the secure broker credential (401)",
        vuln_sim_broker_key.status == 401,
        f"HTTP {vuln_sim_broker_key.status}",
    )

    print(f"{'Caso':<90}{'Resultado':<10}Detalle")
    print("-" * 160)
    for item in results:
        print(f"{item['case']:<90}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"V-10 zoned credential regression FAILED: {failures} of {len(results)}")
        return 1
    print(f"V-10 zoned credential regression PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
