#!/usr/bin/env python3
"""P7 exposure check: the lab ports must listen on 127.0.0.1 only and must not answer on the
host's LAN address.

Requires the compose stack to be up (docker compose up).
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
from pathlib import Path

PORTS = (18001, 18002, 18080, 18081, 18082)


def primary_lan_ip() -> str | None:
    """Best-effort discovery of a non-loopback IPv4 address of this host (no packets are sent)."""
    candidates = []
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.settimeout(0.5)
        probe.connect(("192.0.2.1", 9))  # TEST-NET-1, connect() on UDP sends nothing
        candidates.append(probe.getsockname()[0])
        probe.close()
    except OSError:
        pass
    try:
        for address in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            candidates.append(address[4][0])
    except OSError:
        pass
    for candidate in candidates:
        if candidate and not candidate.startswith("127.") and not candidate.startswith("169.254."):
            return candidate
    return None


def can_connect(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()

    lan_ip = primary_lan_ip()
    results = []
    failures = 0

    def record(case: str, ok: bool, detail: str) -> None:
        nonlocal failures
        if not ok:
            failures += 1
        results.append({"case": case, "ok": ok, "detail": detail})

    for port in PORTS:
        record(
            f"loopback 127.0.0.1:{port} answers",
            can_connect("127.0.0.1", port),
            "connected" if can_connect("127.0.0.1", port) else "refused",
        )

    if lan_ip is None:
        record("LAN address discovered for the exposure test", False, "no non-loopback IPv4 found")
    else:
        for port in PORTS:
            reachable = can_connect(lan_ip, port)
            record(
                f"{lan_ip}:{port} does NOT answer from the LAN",
                not reachable,
                "connection refused (loopback only)" if not reachable else "EXPOSED on the LAN address",
            )

    # The published bindings as reported by Docker must be loopback addresses.
    mapping = subprocess.run(
        ["docker", "compose", "ps", "--format", "json"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    bindings = []
    for line in mapping.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            service = json.loads(line)
        except ValueError:
            continue
        for publisher in service.get("Publishers", []) or []:
            if publisher.get("PublishedPort"):
                bindings.append(
                    f"{service.get('Service')}:{publisher.get('PublishedPort')}->{publisher.get('URL', '')}:{publisher.get('TargetPort')}"
                )
    record(
        "docker reports only loopback publish bindings",
        bool(bindings) and all("127.0.0.1" in binding for binding in bindings),
        f"bindings={bindings}",
    )

    print(f"{'Caso':<60}{'Resultado':<10}Detalle")
    print("-" * 120)
    for item in results:
        print(f"{item['case']:<60}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"Exposure check FAILED: {failures} of {len(results)}")
        return 1
    print(f"Exposure check PASS: {len(results)} of {len(results)} (LAN IP used: {lan_ip})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
