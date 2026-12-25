#!/usr/bin/env python3
"""Point 1 regression: no vulnerable-zone workload can reach host services.

Probes only fleetsec ports (never ports of other projects):
- from inside Vulnerable and sims-vulnerable: no default route, host.docker.internal and the
  internal gateways are unreachable on the published fleetsec ports;
- through the Vulnerable SSRF endpoint: host.docker.internal and the gateway fail at the network
  layer (502 fetch_failed) on those same fleetsec ports;
- the demo + PoC loopback ports (18001, 18002, 18081, 18000) still answer from the host;
- compose publishes only the minimum required ports, all bound to 127.0.0.1.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))

from common import SEED_PASSWORD, http  # noqa: E402

FLEETSEC_PORTS = (18000, 18001, 18002, 18081)
EXPECTED_PUBLISHED = {
    "vulnerable-edge-proxy": {"18001", "18081"},
    "secure-edge-proxy": {"18002", "18000"},
}
WORKLOAD_CONTAINERS = ("fleetsec-vulnerable", "fleetsec-sims-vulnerable")


def run(cmd: list[str], timeout: int = 60):
    return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout)


def login_token(base_url: str) -> str:
    response = http(
        "POST",
        base_url.rstrip("/") + "/api/v1/auth/login",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": "conductor.demo", "password": SEED_PASSWORD}),
    )
    return (response.json() or {}).get("access_token", "") if response.status == 200 else ""


def probe_container(container: str) -> dict[str, int]:
    ports = " ".join(str(p) for p in FLEETSEC_PORTS)
    script = f'''
if grep -qE '^[^[:space:]]+[[:space:]]+00000000' /proc/net/route; then
  echo "default_route:1"
else
  echo "default_route:0"
fi
for p in {ports}; do
  timeout 2 bash -c "exec 3<>/dev/tcp/host.docker.internal/$p" >/dev/null 2>&1
  echo "host.docker.internal:$p:$?"
done
for gw in 203.0.113.1 203.0.113.65 203.0.113.129 203.0.113.193; do
  for p in {ports}; do
    timeout 2 bash -c "exec 3<>/dev/tcp/$gw/$p" >/dev/null 2>&1
    echo "$gw:$p:$?"
  done
done
'''
    proc = subprocess.run(
        ["docker", "exec", "-i", container, "bash", "-s"],
        input=script.encode("utf-8"),
        capture_output=True,
        timeout=90,
    )
    entries: dict[str, int] = {}
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        key, sep, code = line.strip().rpartition(":")
        if sep and code.lstrip("-").isdigit():
            entries[key] = int(code)
    return entries


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vulnerable-url", default="http://127.0.0.1:18001")
    parser.add_argument("--secure-url", default="http://127.0.0.1:18002")
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()

    results: list[dict] = []
    failures = 0

    def record(case: str, ok: bool, detail: str) -> None:
        nonlocal failures
        if not ok:
            failures += 1
        results.append({"case": case, "ok": ok, "detail": detail})

    # 1. Inside both vulnerable-zone workload containers
    for container in WORKLOAD_CONTAINERS:
        entries = probe_container(container)
        record(
            f"{container} has no default route (no host path in general)",
            entries.get("default_route") == 0,
            f"default_route_present={entries.get('default_route')}",
        )
        host_codes = {
            key: code for key, code in entries.items() if key.startswith("host.docker.internal:")
        }
        expected_gateway_keys = {
            f"{gw}:{port}"
            for gw in ("203.0.113.1", "203.0.113.65", "203.0.113.129", "203.0.113.193")
            for port in FLEETSEC_PORTS
        }
        gateway_codes = {key: code for key, code in entries.items() if key in expected_gateway_keys}
        record(
            f"{container} cannot reach host.docker.internal on fleetsec ports",
            len(host_codes) == len(FLEETSEC_PORTS) and all(code != 0 for code in host_codes.values()),
            f"exit_codes={host_codes} (non-zero means failure)",
        )
        record(
            f"{container} cannot reach internal gateways on fleetsec ports",
            len(gateway_codes) == 4 * len(FLEETSEC_PORTS) and all(code != 0 for code in gateway_codes.values()),
            f"probed={len(gateway_codes)} failures={sum(1 for c in gateway_codes.values() if c != 0)}",
        )

    # 2. SSRF from Vulnerable to host.docker.internal and gateway (fleetsec ports only)
    token = login_token(args.vulnerable_url)
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    targets = [
        f"http://host.docker.internal:{port}/" for port in FLEETSEC_PORTS
    ] + [
        f"http://203.0.113.65:{port}/" for port in FLEETSEC_PORTS
    ] + [
        f"http://203.0.113.1:{port}/" for port in FLEETSEC_PORTS
    ]
    ssrf_ok = True
    ssrf_detail = []
    for target in targets:
        response = http(
            "GET",
            args.vulnerable_url.rstrip("/")
            + "/api/v1/diagnostics/fetch?url="
            + quote(target, safe=""),
            headers=headers,
            timeout=12,
        )
        data = response.json() or {}
        ok = response.status == 502 and data.get("error") == "fetch_failed"
        ssrf_ok = ssrf_ok and ok
        ssrf_detail.append(f"{target}->{response.status}:{data.get('error')}")
    record(
        "Vulnerable SSRF cannot reach host.docker.internal or gateway on fleetsec ports (502)",
        ssrf_ok,
        "; ".join(ssrf_detail[:4]) + f" ... ({len(ssrf_detail)} targets)",
    )

    # 3. Host loopback still serves the demo and PoC endpoints
    health_v = http("GET", args.vulnerable_url.rstrip("/") + "/api/v1/health")
    health_s = http("GET", args.secure_url.rstrip("/") + "/api/v1/health")
    fleetpay = http("GET", "http://127.0.0.1:18081/v1/payouts/summary")
    dynamo = http("GET", "http://127.0.0.1:18000/")
    record(
        "demo endpoints remain reachable from the host on 127.0.0.1 (Vulnerable/Secure 200)",
        health_v.status == 200 and "FleetSec.Api.Vulnerable" in health_v.body
        and health_s.status == 200 and "FleetSec.Api.Secure" in health_s.body,
        f"vulnerable={health_v.status} secure={health_s.status}",
    )
    record(
        "PoC support ports remain reachable from the host (FleetPay sim 401, DynamoDB 400)",
        fleetpay.status == 401 and dynamo.status == 400,
        f"fleetpay={fleetpay.status} dynamodb={dynamo.status}",
    )

    # 4. Compose publishing map: minimum services, loopback only
    config_proc = run(["docker", "compose", "config", "--format", "json"])
    config = json.loads(config_proc.stdout) if config_proc.returncode == 0 and config_proc.stdout else {}
    published: dict[str, list[dict]] = {}
    all_loopback = True
    for service_name, service in (config.get("services") or {}).items():
        ports = service.get("ports") or []
        if not ports:
            continue
        published[service_name] = ports
        for mapping in ports:
            if mapping.get("host_ip") != "127.0.0.1":
                all_loopback = False
    published_ports = {
        service: {str(mapping.get("published")) for mapping in mappings}
        for service, mappings in published.items()
    }
    record(
        "only the two fixed-map edge proxies publish ports, exactly the required fleetsec ports",
        published_ports == EXPECTED_PUBLISHED and "18080" not in str(config) and "18082" not in str(config),
        f"published={published_ports}",
    )
    record(
        "every published host port is bound to 127.0.0.1",
        all_loopback,
        f"all_loopback={all_loopback}",
    )

    print(f"{'Caso':<92}{'Resultado':<10}Detalle")
    print("-" * 160)
    for item in results:
        print(f"{item['case']:<92}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"Host isolation FAILED: {failures} of {len(results)}")
        return 1
    print(f"Host isolation PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
