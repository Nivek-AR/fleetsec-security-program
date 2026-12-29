#!/usr/bin/env python3
"""Body transport limit regression on the Secure container: 8192 bytes.

- A normal login request (small JSON body) succeeds with 200.
- A request body of exactly 8193 bytes receives 413. No JSON response body is promised or asserted.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from common import SEED_PASSWORD, http  # noqa: E402
from regression_rate_limit import Container  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-port", type=int, default=18070)
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()

    results: list[dict] = []
    failures = 0
    container: Container | None = None

    def record(case: str, ok: bool, detail: str) -> None:
        nonlocal failures
        if not ok:
            failures += 1
        results.append({"case": case, "ok": ok, "detail": detail})

    try:
        container = Container("fleetsec-body-limit", args.base_port, {})
        normal = http(
            "POST",
            container.base_url + "/api/v1/auth/login",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": "conductor.demo", "password": SEED_PASSWORD}),
        )
        record(
            "normal request passes",
            normal.status == 200,
            f"HTTP {normal.status}",
        )

        payload = json.dumps({"username": "conductor.demo", "password": SEED_PASSWORD})
        oversized_body = payload + (" " * (8193 - len(payload)))
        assert len(oversized_body.encode("utf-8")) == 8193
        oversized = http(
            "POST",
            container.base_url + "/api/v1/auth/login",
            headers={"Content-Type": "application/json"},
            body=oversized_body,
        )
        record(
            "8193-byte body receives 413",
            oversized.status == 413,
            f"HTTP {oversized.status}",
        )
    finally:
        if container is not None:
            container.stop()

    print(f"{'Caso':<44}{'Resultado':<10}Detalle")
    print("-" * 78)
    for item in results:
        print(f"{item['case']:<44}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")
    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
