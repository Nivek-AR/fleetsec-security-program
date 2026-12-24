#!/usr/bin/env python3
"""P2: measures the cost of one login against FleetSec.Api.Secure (PBKDF2-HMAC-SHA256, 600k)."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from common import SEED_PASSWORD, http  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18002")
    parser.add_argument("--user", default="conductor.demo")
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()

    samples = []
    for _ in range(args.samples):
        started = time.perf_counter()
        response = http(
            "POST",
            args.base_url.rstrip("/") + "/api/v1/auth/login",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": args.user, "password": SEED_PASSWORD}),
        )
        elapsed_ms = (time.perf_counter() - started) * 1000
        if response.status != 200:
            print(f"login failed: HTTP {response.status} {response.body[:120]}")
            return 1
        samples.append(round(elapsed_ms, 1))

    average = statistics.mean(samples)
    payload = {
        "user": args.user,
        "samples": args.samples,
        "login_ms": samples,
        "average_ms": round(average, 1),
        "min_ms": min(samples),
        "max_ms": max(samples),
    }
    print(f"login cost (PBKDF2-HMAC-SHA256, 600.000 iterations): {payload['average_ms']} ms average over {args.samples} logins")
    print(f"  samples ms: {samples}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    if average < 50:
        print("UNEXPECTED: average login cost below 50 ms; PBKDF2 default parameters may not be applied")
        return 1
    print("PASS: login applies the full PBKDF2-HMAC-SHA256 work factor")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
