#!/usr/bin/env python3
"""Point 2 / secret hygiene check: no lab secret value appears in evidence or logs.

Retrieves the current broker secrets in memory (Secure identity) and the synthetic vulnerable
literal from source, scans all files under evidence/, local/logs/, local/results/ and the live
container logs, and reports only aggregate counts/names (never the values).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))

from lab_broker_probe import probe_inside_container  # noqa: E402


def container_logs(names: list[str]) -> dict[str, str]:
    logs: dict[str, str] = {}
    for name in names:
        proc = subprocess.run(
            ["docker", "logs", name],
            cwd=str(ROOT),
            capture_output=True,
            timeout=60,
        )
        logs[name] = (proc.stdout or b"").decode("utf-8", "replace") + (proc.stderr or b"").decode("utf-8", "replace")
    return logs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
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

    secrets: dict[str, str] = {}
    vuln_source = (ROOT / "src" / "FleetSec.Api.Vulnerable" / "FleetPay.cs").read_text(encoding="utf-8")
    match = re.search(r"fpk_live_[0-9a-f]{32}", vuln_source)
    if match:
        secrets["vulnerable-synthetic"] = match.group(0)
    for label, secret_name in (
        ("broker-jwt", "jwt-signing-key"),
        ("broker-account-hmac", "account-hmac-key"),
        ("broker-fleetpay", "fleetpay-api-key"),
    ):
        probe = probe_inside_container("fleetsec-secure", secret_name)
        if probe.get_status == 200 and probe.body:
            secrets[label] = probe.body

    record(
        "all current secret values were collected in memory for the scan (not printed)",
        len(secrets) == 4,
        f"collected={sorted(secrets.keys())}",
    )

    files: list[Path] = []
    for directory in ("evidence", "local/logs", "local/results"):
        base = ROOT / directory
        if base.exists():
            files.extend(p for p in base.rglob("*") if p.is_file())
    texts: dict[str, str] = {}
    for path in files:
        try:
            texts[path.relative_to(ROOT).as_posix()] = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    container_names = [
        "fleetsec-vulnerable",
        "fleetsec-secure",
        "fleetsec-secrets-broker",
        "fleetsec-sims-vulnerable",
        "fleetsec-sims-secure",
        "fleetsec-dynamodb-local",
        "fleetsec-dynamodb-init",
    ]
    for name, text in container_logs(container_names).items():
        texts[f"docker-logs:{name}"] = text

    leaked_files: list[str] = []
    leaked_secret_names: set[str] = set()
    for origin, text in texts.items():
        for secret_label, value in secrets.items():
            if value and value in text:
                leaked_files.append(origin)
                leaked_secret_names.add(secret_label)

    record(
        "no secret value appears in evidence files, result JSON, local logs or live container logs",
        not leaked_files,
        f"scanned={len(texts)} sources leaked_secret_names={sorted(leaked_secret_names) or 'none'} "
        f"leaked_files={sorted(set(leaked_files)) or 'none'}",
    )
    # Also ensure no direct synthetic pattern leaked into evidence/logs.
    pattern = re.compile(r"fpk_live_[0-9a-f]{32}")
    pattern_hits = [origin for origin, text in texts.items() if pattern.search(text)]
    record(
        "no raw synthetic credential pattern appears in evidence, results or logs",
        not pattern_hits,
        f"pattern_hits={sorted(set(pattern_hits)) or 'none'}",
    )

    print(f"{'Caso':<90}{'Resultado':<10}Detalle")
    print("-" * 160)
    for item in results:
        print(f"{item['case']:<90}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"Secret leak check FAILED: {failures} of {len(results)}")
        return 1
    print(f"Secret leak check PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
