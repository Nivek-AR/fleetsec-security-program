#!/usr/bin/env python3
"""Point 1 regression: client IP resolution through the standard forwarded-headers middleware.

- X-Forwarded-For forged and rotated from an untrusted connection does not change the IP.
- With an explicit trusted proxy, a forged prefix does not prevail over the IP appended by the
  trusted proxy (rightmost entry, ForwardLimit=1).
- Without a trusted proxy (or with a different trusted proxy configured), the connection IP is used.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from regression_rate_limit import Container, network_gateway  # noqa: E402

WRONG = "WrongPassword!1"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-port", type=int, default=18050)
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()

    results: list[dict] = []
    failures = 0

    def record(case: str, ok: bool, detail: str) -> None:
        nonlocal failures
        if not ok:
            failures += 1
        results.append({"case": case, "ok": ok, "detail": detail})

    gateway = network_gateway()
    if not gateway:
        print("network gateway not found (compose network missing)", file=sys.stderr)
        return 1

    base_env = {
        "AUTH_IP_LIMIT": "2",
        "AUTH_IP_WINDOW_SECONDS": "60",
        "AUTH_IP_ACCOUNT_LIMIT": "1000",
        "AUTH_IP_ACCOUNT_WINDOW_SECONDS": "60",
        "AUTH_ACCOUNT_LIMIT": "1000",
        "AUTH_ACCOUNT_WINDOW_SECONDS": "60",
        "AUTH_GLOBAL_LIMIT": "1000",
        "AUTH_GLOBAL_WINDOW_SECONDS": "60",
        "AUTH_BLOCK_INITIAL_SECONDS": "5",
        "AUTH_BLOCK_MAX_SECONDS": "20",
    }
    containers: list[Container] = []
    try:
        # ---------------------------------------------------------------- untrusted connection
        untrusted = Container("fleetsec-ip-untrusted", args.base_port, dict(base_env))
        containers.append(untrusted)
        statuses = [
            untrusted.login(f"user.{i}", WRONG, headers={"X-Forwarded-For": f"198.51.100.{i}"})[0]
            for i in range(1, 4)
        ]
        record(
            "forged and rotated XFF from an untrusted connection does not change the client IP",
            statuses == [401, 401, 429],
            f"statuses={statuses} (third must be throttled by the fixed connection IP)",
        )

        # ---------------------------------------------- unrelated trusted proxy configured
        unrelated = Container(
            "fleetsec-ip-unrelated-proxy",
            args.base_port + 1,
            {**base_env, "TRUSTED_PROXIES": "203.0.113.200"},
        )
        containers.append(unrelated)
        unrelated_statuses = [
            unrelated.login(f"other.{i}", WRONG, headers={"X-Forwarded-For": f"203.0.113.{i}"})[0]
            for i in range(1, 4)
        ]
        record(
            "no trusted proxy on the connection path means the connection IP is used",
            unrelated_statuses == [401, 401, 429],
            f"statuses={unrelated_statuses}",
        )

        # --------------------------------------------------------- trusted immediate proxy
        trusted = Container(
            "fleetsec-ip-trusted",
            args.base_port + 2,
            {**base_env, "TRUSTED_PROXIES": gateway, "FORWARDED_HEADERS_LIMIT": "1"},
        )
        containers.append(trusted)
        first = trusted.login("conductor.demo", WRONG, headers={"X-Forwarded-For": "9.9.9.9, 203.0.113.10"})[0]
        second = trusted.login("conductor.demo", WRONG, headers={"X-Forwarded-For": "8.8.8.8, 203.0.113.10"})[0]
        third = trusted.login("conductor.demo", WRONG, headers={"X-Forwarded-For": "7.7.7.7, 203.0.113.10"})[0]
        other_client = trusted.login(
            "conductor.demo", WRONG, headers={"X-Forwarded-For": "9.9.9.9, 203.0.113.11"}
        )[0]
        record(
            "forged prefix does not prevail over the IP added by the trusted proxy",
            first == 401 and second == 401 and third == 429,
            f"statuses={[first, second, third]} (same rightmost 203.0.113.10 throttled)",
        )
        record(
            "changing the trusted proxy's appended IP allows a different client",
            other_client == 401,
            f"HTTP {other_client} (same forged 9.9.9.9 but rightmost 203.0.113.11)",
        )
    finally:
        for container in containers:
            container.stop()

    print(f"{'Caso':<78}{'Resultado':<10}Detalle")
    print("-" * 140)
    for item in results:
        print(f"{item['case']:<78}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"Client IP regression FAILED: {failures} of {len(results)}")
        return 1
    print(f"Client IP regression PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
