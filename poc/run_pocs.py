#!/usr/bin/env python3
"""Run the FleetSec PoC suite against the vulnerable and the hardened build and print the matrix.

Exit code 0 only when every V-ID is EXPLOITED on the vulnerable build and BLOCKED on Secure.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

from common import Ctx  # noqa: E402

MODULES = [
    "v01_sqli",
    "v02_jwt_alg_none",
    "v03_ssrf",
    "v04_xxe",
    "v05_mass_assignment",
    "v06_path_traversal",
    "v07_rate_limit",
    "v08_pii_logging",
    "v09_idor",
    "v10_hardcoded_credentials",
    "v11_cors",
    "v12_security_headers",
    "v13_open_redirect",
]


def build_ctx(args, variant: str, base_url: str, logs: str | None) -> Ctx:
    project = ROOT / "src" / (
        "FleetSec.Api.Vulnerable" if variant == "vulnerable" else "FleetSec.Api.Secure"
    )
    return Ctx(
        base_url=base_url,
        repo_root=ROOT,
        variant=variant,
        project_dir=project,
        canary_file=args.canary_file,
        metadata_url=args.metadata_url,
        diag_url=args.diag_url,
        fleetpay_url=args.fleetpay_url,
        logs_file=Path(logs) if logs else None,
    )


def run_variant(ctx: Ctx, only: set[str] | None) -> dict[str, dict]:
    results: dict[str, dict] = {}
    for name in MODULES:
        module = importlib.import_module(name)
        if only and module.VULN_ID not in only:
            continue
        try:
            exploited, evidence = module.exploit(ctx)
        except Exception as exc:  # a PoC crash is a failed PoC, never a silent pass
            exploited, evidence = False, f"PoC error: {type(exc).__name__}: {exc}"
        results[module.VULN_ID] = {
            "title": module.TITLE,
            "exploited": bool(exploited),
            "evidence": evidence,
        }
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vulnerable", default="http://127.0.0.1:18001")
    parser.add_argument("--secure", default="http://127.0.0.1:18002")
    parser.add_argument("--logs-vulnerable", default=None, help="app log file of the vulnerable build")
    parser.add_argument("--logs-secure", default=None, help="app log file of the hardened build")
    parser.add_argument("--canary-file", default="/app/Fixtures/canary.txt")
    parser.add_argument(
        "--metadata-url",
        default="http://metadata-sim:8082/latest/meta-data/iam/security-credentials/fleetsec-lab-role",
    )
    parser.add_argument("--diag-url", default="http://diag-sim:8080/status")
    parser.add_argument("--fleetpay-url", default="http://127.0.0.1:18081")
    parser.add_argument("--only", default="", help="comma separated V-IDs")
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()

    only = {item.strip().upper() for item in args.only.split(",") if item.strip()} or None

    vulnerable = run_variant(build_ctx(args, "vulnerable", args.vulnerable, args.logs_vulnerable), only)
    secure = run_variant(build_ctx(args, "secure", args.secure, args.logs_secure), only)

    print(
        f"{'ID':<6}{'Vulnerabilidad':<30}{'Vulnerable':<14}{'Secure':<14}{'Resultado':<8}"
    )
    print("-" * 100)
    failures = 0
    for vuln_id in sorted(vulnerable):
        vuln = vulnerable[vuln_id]
        sec = secure.get(vuln_id, {"exploited": True, "evidence": "missing"})
        vuln_label = "EXPLOTADO" if vuln["exploited"] else "NO EXPLOTADO"
        sec_label = "BLOQUEADO" if not sec["exploited"] else "EXPLOTADO"
        ok = vuln["exploited"] and not sec["exploited"]
        if not ok:
            failures += 1
        print(
            f"{vuln_id:<6}{vuln['title']:<30}{vuln_label:<14}{sec_label:<14}{'PASS' if ok else 'FAIL'}"
        )
    print()
    for vuln_id in sorted(vulnerable):
        print(f"{vuln_id} vulnerable: {vulnerable[vuln_id]['evidence']}")
        print(f"{vuln_id} secure    : {secure.get(vuln_id, {}).get('evidence', 'n/a')}")

    if args.json_output:
        Path(args.json_output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_output).write_text(
            json.dumps({"vulnerable": vulnerable, "secure": secure}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        print(f"\nJSON written to {args.json_output}")

    print()
    if failures:
        print(f"PoC matrix FAILED: {failures} of {len(vulnerable)} findings did not behave as expected")
        return 1
    print(f"PoC matrix PASS: {len(vulnerable)} findings exploited on Vulnerable and blocked on Secure")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
