#!/usr/bin/env python3
"""P1 startup tests: FleetSec.Api.Secure refuses to start without a strong external JWT key
and starts + validates a legitimate JWT when a valid key is supplied.

Runs the built Docker image (docker run) so the evidence is the real container entrypoint.
Exit code 0 only when every case behaves as expected. The key values are printed never.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import time
import urllib.error
import urllib.request

HERE = __file__.rsplit("poc", 1)[0]
SEED_PASSWORD = "FleetSec!Demo2026"


def docker(args, timeout=60, input_text=None):
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        input=input_text,
    )


def http_json(method, url, body=None, headers=None, timeout=10):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read().decode() or "{}")
    except urllib.error.HTTPError as error:
        raw = error.read().decode()
        try:
            return error.code, json.loads(raw or "{}")
        except ValueError:
            return error.code, {"raw": raw}


def invalid_key_cases():
    return [
        ("missing key", None),
        ("empty key", ""),
        ("short 12-char key", "abcdefghijkl"),
        ("32-char base64 of 24 bytes", base64.b64encode(os.urandom(24)).decode()),
        ("known development key", "fleetsec-local-dev-signing-key-0123456789abcdef"),
        ("low entropy key", base64.b64encode(b"A" * 64).decode()),
    ]


def random_key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="fleetsec-lab-secure")
    parser.add_argument("--port", type=int, default=18012)
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()

    results = []
    failures = 0

    def record_refusal(label: str, proc, expected_text: str = "FATAL") -> None:
        nonlocal failures
        output = proc.stderr + proc.stdout
        ok = proc.returncode != 0 and expected_text in output
        if not ok:
            failures += 1
        results.append(
            {
                "case": f"refuses to start: {label}",
                "ok": ok,
                "exit_code": proc.returncode,
                "detail": (proc.stderr.strip().splitlines() or ["no output"])[-1][:160],
            }
        )

    for label, key in invalid_key_cases():
        cmd = ["run", "--rm", args.image]
        cmd[1:1] = ["-e", f"AUTH_ACCOUNT_HMAC_KEY={random_key()}"]
        if key is not None:
            cmd[1:1] = ["-e", f"JWT_SIGNING_KEY={key}"]
        record_refusal(label, docker(cmd, timeout=90))

    # The account HMAC key is mandatory and must be separate from the JWT signing key.
    jwt_only = random_key()
    cmd = ["run", "--rm", "-e", f"JWT_SIGNING_KEY={jwt_only}", args.image]
    record_refusal("missing account HMAC key", docker(cmd, timeout=90), "AUTH_ACCOUNT_HMAC_KEY")
    cmd = [
        "run", "--rm",
        "-e", f"JWT_SIGNING_KEY={jwt_only}",
        "-e", f"AUTH_ACCOUNT_HMAC_KEY={jwt_only}",
        args.image,
    ]
    record_refusal("account HMAC key equal to JWT signing key", docker(cmd, timeout=90), "separate key")

    # Valid random keys: the container must start and validate a legitimate JWT.
    valid_key = random_key()
    name = "fleetsec-startup-test"
    docker(["rm", "-f", name])
    run = docker(
        [
            "run",
            "-d",
            "--name",
            name,
            "-e",
            f"JWT_SIGNING_KEY={valid_key}",
            "-e",
            f"AUTH_ACCOUNT_HMAC_KEY={random_key()}",
            "-e",
            "FLEETPAY_API_KEY=synthetic-lab-value-for-startup-test",
            "-p",
            f"127.0.0.1:{args.port}:8080",
            "--tmpfs",
            "/app/data:uid=1654,gid=1654,mode=755",
            "--tmpfs",
            "/tmp:uid=1654,gid=1654,mode=755",
            args.image,
        ],
        timeout=90,
    )
    started = run.returncode == 0
    if not started:
        results.append({"case": "starts with a valid 32-byte key", "ok": False, "detail": run.stderr.strip()[:160]})
        failures += 1
    else:
        base = f"http://127.0.0.1:{args.port}"
        healthy = False
        for _ in range(40):
            try:
                status, body = http_json("GET", base + "/api/v1/health", timeout=3)
                if status == 200 and body.get("service") == "FleetSec.Api.Secure":
                    healthy = True
                    break
            except Exception:  # noqa: BLE001
                time.sleep(0.5)
        login_status, login_body = (0, {})
        me_status, me_body = (0, {})
        forged_status, _ = (0, {})
        if healthy:
            login_status, login_body = http_json(
                "POST",
                base + "/api/v1/auth/login",
                {"username": "conductor.demo", "password": SEED_PASSWORD},
            )
            token = login_body.get("access_token") or ""
            me_status, me_body = http_json(
                "GET", base + "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
            )
            # an unsigned alg:none token must still be rejected
            forged_status, _ = http_json(
                "GET",
                base + "/api/v1/auth/me",
                headers={"Authorization": "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIzIiwidXNlcm5hbWUiOiJhZG1pbi5kZW1vIiwicm9sZSI6ImFkbWluIiwiaXNzIjoiZmVsdHNlYyIsImF1ZCI6ImZlbHRzZWMtYXBpIiwiZXhwIjo0MTAyNDQ0ODAwfQ."},  # gitleaks:allow synthetic alg:none test vector
            )
        ok = (
            healthy
            and login_status == 200
            and me_status == 200
            and me_body.get("username") == "conductor.demo"
            and forged_status == 401
        )
        if not ok:
            failures += 1
        results.append(
            {
                "case": "starts with a valid 32-byte key and validates a legitimate JWT",
                "ok": ok,
                "detail": (
                    f"health={healthy} login={login_status} me={me_status} "
                    f"me_user={me_body.get('username')} alg_none={forged_status}"
                ),
            }
        )
        docker(["rm", "-f", name])

    print(f"{'Caso':<62}{'Resultado':<10}Detalle")
    print("-" * 130)
    for item in results:
        print(f"{item['case']:<62}{'PASS' if item['ok'] else 'FAIL':<10}{item.get('detail', '')}")

    if args.json_output:
        with open(args.json_output, "w", encoding="utf-8") as handle:
            json.dump(results, handle, indent=2, ensure_ascii=False)

    print()
    if failures:
        print(f"Secure startup tests FAILED: {failures} of {len(results)}")
        return 1
    print(f"Secure startup tests PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
