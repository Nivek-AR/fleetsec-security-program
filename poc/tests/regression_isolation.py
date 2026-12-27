#!/usr/bin/env python3
"""Network-zone isolation and authenticated secrets-broker regression.

Automated checks run from inside the containers:
- no service/container joins the vulnerable zone and the secure zone; no cross-zone startup deps;
  workload containers join only internal zone/ingress networks (never a non-internal edge network);
- from Vulnerable, DNS/TCP/HTTP to the broker and secure services fails by network segmentation;
- Vulnerable SSRF to broker/secure names and IPs fails at the network layer (502), while its own
  zone metadata-sim is still reachable;
- an unauthorized temporary container in the secure zone is denied enrollment (403) and secret
  fetch (401); a CSR or self-signed certificate claiming CN=secure gets no secret; the broker
  validates every client certificate chain against its in-memory CA;
- Secure obtains its authorized secrets, and sims-secure obtains only the FleetPay credential
  (JWT/HMAC denied);
- Secure SSRF control rejects broker/secure destinations with 400 url_not_allowed even though
  Secure itself can reach the broker.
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
sys.path.insert(0, str(HERE))

from common import SEED_PASSWORD, http  # noqa: E402
from lab_broker_probe import (  # noqa: E402
    SECURE_ZONE,
    VULNERABLE_ZONE,
    probe_from_untrusted_container,
    probe_inside_container,
)

VULN_CONTAINERS = {"fleetsec-vulnerable", "fleetsec-sims-vulnerable"}
SECURE_CONTAINERS = {
    "fleetsec-secure",
    "fleetsec-secrets-broker",
    "fleetsec-sims-secure",
    "fleetsec-dynamodb-local",
    "fleetsec-dynamodb-init",
}
EDGE_PROXIES = {"fleetsec-vulnerable-edge-proxy", "fleetsec-secure-edge-proxy"}
VULN_NETWORKS = {"fleetsec-vulnerable-zone", "fleetsec-vulnerable-ingress"}
SECURE_NETWORKS = {"fleetsec-secure-zone", "fleetsec-secure-ingress"}


def run(cmd: list[str], timeout: int = 60):
    return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout)


def inspect_networks() -> dict[str, set[str]]:
    names = sorted(VULN_CONTAINERS | SECURE_CONTAINERS | EDGE_PROXIES)
    proc = run(["docker", "inspect", *names])
    data = json.loads(proc.stdout)
    result = {}
    for container in data:
        name = container["Name"].lstrip("/")
        result[name] = set((container.get("NetworkSettings", {}).get("Networks") or {}).keys())
    return result


def inspect_network_internal() -> dict[str, bool]:
    names = sorted(VULN_NETWORKS | SECURE_NETWORKS | {"fleetsec-vulnerable-edge", "fleetsec-secure-edge"})
    proc = run(["docker", "network", "inspect", *names])
    data = json.loads(proc.stdout)
    return {item["Name"]: bool(item.get("Internal")) for item in data}


def login_token(base_url: str) -> str:
    response = http(
        "POST",
        base_url.rstrip("/") + "/api/v1/auth/login",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": "conductor.demo", "password": SEED_PASSWORD}),
    )
    return (response.json() or {}).get("access_token", "") if response.status == 200 else ""


def vulnerable_inner_probe() -> str:
    script = r'''
for h in secrets-broker secure sims-secure dynamodb-local; do
  timeout 1 getent hosts "$h" >/dev/null 2>&1
  echo "dns:$h:$?"
done
for target in 203.0.113.130:8090 203.0.113.130:8443 203.0.113.131:8080 203.0.113.132:8081 203.0.113.133:8000; do
  h=${target%:*}; p=${target#*:}
  timeout 1 bash -c "exec 3<>/dev/tcp/$h/$p" >/dev/null 2>&1
  echo "tcp:$target:$?"
done
timeout 1 bash -c "exec 3<>/dev/tcp/203.0.113.11/8081" >/dev/null 2>&1
echo "tcp:own-fleetpay:$?"
'''
    proc = subprocess.run(
        ["docker", "exec", "-i", "fleetsec-vulnerable", "bash", "-s"],
        input=script.encode("utf-8"),
        capture_output=True,
        timeout=60,
    )
    return proc.stdout.decode("utf-8", "replace")


def plain_http_secret_denied() -> tuple[int | None, str]:
    script = r'''
exec 3<>/dev/tcp/secrets-broker/8090 || { echo "CONNECT_FAILED"; exit 0; }
printf 'GET /secrets/jwt-signing-key HTTP/1.1\r\nHost: secrets-broker\r\nConnection: close\r\n\r\n' >&3
timeout 5 cat <&3 | head -1
'''
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "--network", SECURE_ZONE, "--ip", "203.0.113.190",
            "--entrypoint", "bash", "-i", "fleetsec-lab-secure", "-s",
        ],
        input=script.encode("utf-8"),
        capture_output=True,
        timeout=60,
    )
    out = proc.stdout.decode("utf-8", "replace").strip()
    parts = out.split()
    status = int(parts[1]) if len(parts) >= 2 and parts[0].startswith("HTTP/") else None
    return status, out


def ca_endpoint_public_only() -> tuple[bool, bool]:
    script = r'''
exec 3<>/dev/tcp/secrets-broker/8090 || { echo "CONNECT_FAILED"; exit 0; }
printf 'GET /ca HTTP/1.1\r\nHost: secrets-broker\r\nConnection: close\r\n\r\n' >&3
timeout 5 cat <&3
'''
    proc = subprocess.run(
        ["docker", "exec", "-i", "fleetsec-secure", "bash", "-s"],
        input=script.encode("utf-8"),
        capture_output=True,
        timeout=30,
    )
    out = proc.stdout.decode("utf-8", "replace")
    return ("BEGIN CERTIFICATE" in out, "PRIVATE KEY" in out)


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

    # ------------------------------------------------------------------ 1. Docker topology
    networks = inspect_networks()
    zone_map = {
        "fleetsec-vulnerable": "vuln",
        "fleetsec-sims-vulnerable": "vuln",
        "fleetsec-secure": "secure",
        "fleetsec-secrets-broker": "secure",
        "fleetsec-sims-secure": "secure",
        "fleetsec-dynamodb-local": "secure",
        "fleetsec-dynamodb-init": "secure",
        "fleetsec-vulnerable-edge-proxy": "vuln-edge",
        "fleetsec-secure-edge-proxy": "secure-edge",
    }
    record(
        "vulnerable workload containers join only internal zone + ingress networks (never an edge network)",
        all(
            VULNERABLE_ZONE in networks[name]
            and networks[name] <= VULN_NETWORKS
            and "fleetsec-vulnerable-edge" not in networks[name]
            for name in VULN_CONTAINERS
        ),
        f"networks={ {n: sorted(networks[n]) for n in sorted(VULN_CONTAINERS)} }",
    )
    record(
        "secure workload containers join only internal secure zone/ingress networks (never an edge network)",
        all(
            SECURE_ZONE in networks[name]
            and networks[name] <= SECURE_NETWORKS
            and "fleetsec-secure-edge" not in networks[name]
            for name in SECURE_CONTAINERS
        ),
        f"networks={ {n: sorted(networks[n]) for n in sorted(SECURE_CONTAINERS)} }",
    )
    record(
        "fixed-map edge proxies join only their zone ingress plus the zone edge network",
        all(
            "fleetsec-vulnerable-edge-proxy" in name or "fleetsec-secure-edge-proxy" in name
            for name in EDGE_PROXIES
        )
        and networks["fleetsec-vulnerable-edge-proxy"] <= {"fleetsec-vulnerable-ingress", "fleetsec-vulnerable-edge"}
        and networks["fleetsec-secure-edge-proxy"] <= {"fleetsec-secure-ingress", "fleetsec-secure-edge"}
        and not any(n.startswith("fleetsec-secure") for n in networks["fleetsec-vulnerable-edge-proxy"])
        and not any(n.startswith("fleetsec-vulnerable") for n in networks["fleetsec-secure-edge-proxy"]),
        f"networks={ {n: sorted(networks[n]) for n in sorted(EDGE_PROXIES)} }",
    )
    internal = inspect_network_internal()
    record(
        "zone and ingress networks are Docker-internal; only the two fixed-map proxy edge networks are not",
        all(internal.get(n) for n in sorted(VULN_NETWORKS | SECURE_NETWORKS))
        and not internal.get("fleetsec-vulnerable-edge")
        and not internal.get("fleetsec-secure-edge"),
        "internal=" + str({n: internal.get(n) for n in sorted(internal)}),
    )
    shared_networks = set()
    for name in VULN_CONTAINERS | {"fleetsec-vulnerable-edge-proxy"}:
        shared_networks |= networks[name]
    secure_networks = set()
    for name in SECURE_CONTAINERS | {"fleetsec-secure-edge-proxy"}:
        secure_networks |= networks[name]
    overlap = shared_networks & secure_networks
    record(
        "no Docker network is shared between the two zones or their edge proxies",
        not overlap,
        f"shared_networks={sorted(overlap) or 'none'}",
    )

    config_json = run(["docker", "compose", "config", "--format", "json"], timeout=60)
    config = json.loads(config_json.stdout) if config_json.returncode == 0 and config_json.stdout else {}
    service_zones = {
        "vulnerable": "vuln",
        "sims-vulnerable": "vuln",
        "vulnerable-edge-proxy": "vuln-edge",
        "secure": "secure",
        "secrets-broker": "secure",
        "sims-secure": "secure",
        "dynamodb-local": "secure",
        "dynamodb-init": "secure",
        "secure-edge-proxy": "secure-edge",
    }
    cross_deps = []
    for service_name, service in (config.get("services") or {}).items():
        zone = service_zones.get(service_name)
        deps = service.get("depends_on") or []
        if isinstance(deps, dict):
            deps = list(deps.keys())
        for dep in deps:
            if service_zones.get(dep) != zone:
                cross_deps.append(f"{service_name}->{dep}")
    record(
        "no startup dependency exists between zones",
        not cross_deps and len(service_zones) == 9 and set((config.get("services") or {}).keys()) == set(service_zones),
        f"cross_zone_deps={cross_deps or 'none'} services={len(config.get('services') or {})}",
    )

    # ---------------------------------------------------------- 2. From inside Vulnerable
    inner = vulnerable_inner_probe()
    entries = {}
    for line in inner.splitlines():
        key, sep, code = line.strip().rpartition(":")
        if sep and code.lstrip("-").isdigit():
            entries[key] = int(code)
    dns_secure = [
        entries.get(f"dns:{h}") for h in ("secrets-broker", "secure", "sims-secure", "dynamodb-local")
    ]
    tcp_secure = [
        entries.get(f"tcp:{h}:{p}")
        for h, p in (
            ("203.0.113.130", "8090"),
            ("203.0.113.130", "8443"),
            ("203.0.113.131", "8080"),
            ("203.0.113.132", "8081"),
            ("203.0.113.133", "8000"),
        )
    ]
    record(
        "from Vulnerable, DNS resolution of broker/secure names fails",
        all(code is not None and code != 0 for code in dns_secure),
        f"getent_exit_codes={dns_secure} (non-zero means failure)",
    )
    record(
        "from Vulnerable, TCP connections to broker/secure IPs fail",
        all(code is not None and code != 0 for code in tcp_secure) and entries.get("tcp:own-fleetpay") == 0,
        f"tcp_exit_codes={tcp_secure} own_zone_fleetpay={entries.get('tcp:own-fleetpay')}",
    )

    # ------------------------------------------- 3. Vulnerable SSRF and network failure
    vuln_token = login_token(args.vulnerable_url)
    vuln_headers = {"Authorization": f"Bearer {vuln_token}"} if vuln_token else {}
    ssrf_targets = [
        ("broker name http", "http://secrets-broker:8090/secrets/jwt-signing-key"),
        ("broker name https", "https://secrets-broker:8443/secrets/jwt-signing-key"),
        ("broker IP http", "http://203.0.113.130:8090/secrets/jwt-signing-key"),
        ("secure name", "http://secure:8080/api/v1/health"),
        ("secure IP", "http://203.0.113.131:8080/api/v1/health"),
    ]
    for label, target in ssrf_targets:
        response = http(
            "GET",
            args.vulnerable_url.rstrip("/")
            + "/api/v1/diagnostics/fetch?url="
            + quote(target, safe=""),
            headers=vuln_headers,
            timeout=12,
        )
        data = response.json() or {}
        ok = response.status == 502 and data.get("error") == "fetch_failed"
        record(
            f"Vulnerable SSRF to {label} fails at the network layer (502), not app validation",
            ok,
            f"HTTP {response.status} error={data.get('error')}",
        )
    own_zone = http(
        "GET",
        args.vulnerable_url.rstrip("/")
        + "/api/v1/diagnostics/fetch?url="
        + quote("http://metadata-sim:8082/latest/meta-data/iam/security-credentials/fleetsec-lab-role", safe=""),
        headers=vuln_headers,
    )
    record(
        "Vulnerable SSRF still reaches its own-zone metadata-sim (proves network failure is isolation)",
        own_zone.status == 200 and "accesskeyid" in own_zone.body.lower(),
        f"HTTP {own_zone.status}",
    )

    # ------------------------------------------------- 4. Broker authentication denial
    unauth_jwt = probe_from_untrusted_container("jwt-signing-key", csr_cn="secure")
    unauth_hmac = probe_from_untrusted_container("account-hmac-key", csr_cn="secure")
    unauth_nocert = probe_from_untrusted_container("jwt-signing-key", do_enroll=False, with_cert=False)
    spoof_self_signed = probe_from_untrusted_container(
        "jwt-signing-key", do_enroll=False, csr_cn="secure", self_signed_get=True
    )
    plain_status, plain_raw = plain_http_secret_denied()
    record(
        "unauthorized container spoofing CN=secure is denied enrollment (403) and gets no JWT",
        unauth_jwt.enroll_status == 403 and unauth_jwt.get_status in (401, 403) and not unauth_jwt.body,
        f"enroll={unauth_jwt.enroll_status} get={unauth_jwt.get_status} body_empty={not unauth_jwt.body}",
    )
    record(
        "unauthorized container spoofing CN=secure gets no account HMAC key",
        unauth_hmac.enroll_status == 403 and unauth_hmac.get_status in (401, 403) and not unauth_hmac.body,
        f"enroll={unauth_hmac.enroll_status} get={unauth_hmac.get_status} body_empty={not unauth_hmac.body}",
    )
    record(
        "self-signed certificate claiming CN=secure is rejected by broker CA chain validation (no secret)",
        spoof_self_signed.get_status in (None, 401, 403) and not spoof_self_signed.body,
        f"get={spoof_self_signed.get_status} body_empty={not spoof_self_signed.body}",
    )
    record(
        "secret endpoint without a client certificate is denied (401) and plain HTTP port serves no secret",
        unauth_nocert.get_status == 401 and not unauth_nocert.body and plain_status in (400, 404, 405),
        f"no_cert_get={unauth_nocert.get_status} plain_http={plain_status}",
    )
    ca_has_cert, ca_has_private_key = ca_endpoint_public_only()
    record(
        "broker CA endpoint exposes only its public certificate, never its private key",
        ca_has_cert and not ca_has_private_key,
        f"has_certificate={ca_has_cert} contains_private_key={ca_has_private_key}",
    )

    # ---------------------------------------------- 5. Authorized secret scoping
    secure_jwt = probe_inside_container("fleetsec-secure", "jwt-signing-key")
    secure_hmac = probe_inside_container("fleetsec-secure", "account-hmac-key")
    secure_pay = probe_inside_container("fleetsec-secure", "fleetpay-api-key")
    secure_unknown = probe_inside_container("fleetsec-secure", "not-a-secret")
    sims_pay = probe_inside_container("fleetsec-sims-secure", "fleetpay-api-key")
    sims_jwt = probe_inside_container("fleetsec-sims-secure", "jwt-signing-key")
    sims_hmac = probe_inside_container("fleetsec-sims-secure", "account-hmac-key")
    record(
        "Secure obtains its authorized JWT, account HMAC and FleetPay credentials",
        all(r.enroll_status == 200 and r.get_status == 200 and len(r.body) > 10 for r in (secure_jwt, secure_hmac, secure_pay)),
        f"statuses={[(r.enroll_status, r.get_status, len(r.body)) for r in (secure_jwt, secure_hmac, secure_pay)]}",
    )
    record(
        "Secure is denied an unknown secret by default",
        secure_unknown.get_status in (403, 404) and not secure_unknown.body,
        f"status={secure_unknown.get_status}",
    )
    record(
        "sims-secure obtains only its FleetPay credential; JWT and account HMAC are denied",
        sims_pay.enroll_status == 200 and sims_pay.get_status == 200 and len(sims_pay.body) > 10
        and sims_jwt.get_status == 403 and sims_hmac.get_status == 403
        and not sims_jwt.body and not sims_hmac.body,
        f"fleetpay={sims_pay.get_status} jwt={sims_jwt.get_status} hmac={sims_hmac.get_status}",
    )
    record(
        "both secure-zone consumers receive the same zone FleetPay credential",
        sims_pay.body == secure_pay.body,
        "same_credential=True" if sims_pay.body == secure_pay.body else "same_credential=False",
    )
    # Compare with the vulnerable-source credential without printing either value.
    vulnerable_source = (ROOT / "src" / "FleetSec.Api.Vulnerable" / "FleetPay.cs").read_text(encoding="utf-8")
    import re

    vuln_match = re.search(r"fpk_live_[0-9a-f]{32}", vulnerable_source)
    vulnerable_key = vuln_match.group(0) if vuln_match else ""
    record(
        "secure-zone FleetPay credential is independent from the vulnerable synthetic credential",
        bool(vulnerable_key) and bool(secure_pay.body) and secure_pay.body != vulnerable_key,
        f"different={'True' if secure_pay.body != vulnerable_key else 'False'}",
    )

    # ------------------------------------------- 6. Secure SSRF app control (contrast)
    secure_token = login_token(args.secure_url)
    secure_headers = {"Authorization": f"Bearer {secure_token}"} if secure_token else {}
    for label, target in [
        ("broker http", "http://secrets-broker:8090/secrets/jwt-signing-key"),
        ("broker https", "https://secrets-broker:8443/secrets/jwt-signing-key"),
        ("broker IP", "http://203.0.113.130:8090/secrets/jwt-signing-key"),
        ("fleetpay internal", "http://fleetpay-sim:8081/internal/config"),
        ("metadata-sim", "http://metadata-sim:8082/latest/meta-data/"),
    ]:
        response = http(
            "GET",
            args.secure_url.rstrip("/")
            + "/api/v1/diagnostics/fetch?url="
            + quote(target, safe=""),
            headers=secure_headers,
        )
        data = response.json() or {}
        record(
            f"Secure SSRF control rejects {label} with 400 url_not_allowed (app policy)",
            response.status == 400 and data.get("error") == "url_not_allowed",
            f"HTTP {response.status} error={data.get('error')}",
        )
    allowed_diag = http(
        "GET",
        args.secure_url.rstrip("/")
        + "/api/v1/diagnostics/fetch?url="
        + quote("http://diag-sim:8080/status", safe=""),
        headers=secure_headers,
    )
    record(
        "Secure allowlisted diag-sim still works",
        allowed_diag.status == 200 and "ok" in allowed_diag.body,
        f"HTTP {allowed_diag.status}",
    )

    print(f"{'Caso':<88}{'Resultado':<10}Detalle")
    print("-" * 160)
    for item in results:
        print(f"{item['case']:<88}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"Isolation regression FAILED: {failures} of {len(results)}")
        return 1
    print(f"Isolation regression PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
