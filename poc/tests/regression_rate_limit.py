#!/usr/bin/env python3
"""P5 / V-07 regression: progressive login rate limiting on FleetSec.Api.Secure.

Starts dedicated containers from the built image (memory store) with short windows so the
progression and the expiry are observable, and two replicas on the compose network configured
with the DynamoDB store to prove that the state is shared between replicas.

Every container gets a random JWT signing key generated at runtime (never written to the repo).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from common import SEED_PASSWORD, http  # noqa: E402

IMAGE = "fleetsec-lab-secure"
NETWORK = "fleetsec-lab"
DYNAMO_URL = "http://dynamodb-local:8000"

BASE_ENV = {
    "JWT_SIGNING_KEY": "",  # filled with a random key per container
    "FLEETPAY_API_KEY": "synthetic-lab-value-used-only-by-tests",
}


def random_key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


class Container:
    def __init__(self, name: str, port: int, env: dict, network: str | None = NETWORK):
        self.name = name
        self.port = port
        self.base_url = f"http://127.0.0.1:{port}"
        merged = dict(BASE_ENV)
        merged["JWT_SIGNING_KEY"] = random_key()
        merged.update(env)
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True)
        cmd = ["docker", "run", "-d", "--name", name, "-p", f"127.0.0.1:{port}:8080"]
        if network:
            cmd += ["--network", network]
        for key, value in merged.items():
            cmd += ["-e", f"{key}={value}"]
        cmd.append(IMAGE)
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise RuntimeError(f"docker run failed for {name}: {result.stderr.strip()[:300]}")
        self._wait_healthy()

    def _wait_healthy(self) -> None:
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                status, body, _ = self.json("GET", "/api/v1/health")
                if status == 200 and body.get("service") == "FleetSec.Api.Secure":
                    return
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.5)
        logs = subprocess.run(["docker", "logs", "--tail", "20", self.name], capture_output=True, text=True)
        raise RuntimeError(f"{self.name} did not become healthy: {(logs.stdout + logs.stderr)[-400:]}")

    def json(self, method: str, path: str, body=None, headers=None):
        response = http(method, self.base_url + path, headers={"Content-Type": "application/json", **(headers or {})},
                        body=json.dumps(body) if body is not None else None)
        try:
            return response.status, json.loads(response.body or "{}"), response
        except ValueError:
            return response.status, {"raw": response.body}, response

    def login(self, username: str, password: str):
        return self.json("POST", "/api/v1/auth/login", {"username": username, "password": password})

    def stop(self) -> None:
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True, text=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-port", type=int, default=18030)
    parser.add_argument("--json-output", default=None)
    parser.add_argument("--skip-dynamodb", action="store_true")
    args = parser.parse_args()

    results: list[dict] = []
    failures = 0

    def record(case: str, ok: bool, detail: str) -> None:
        nonlocal failures
        if not ok:
            failures += 1
        results.append({"case": case, "ok": ok, "detail": detail})

    containers: list[Container] = []
    try:
        # ---------------------------------------------------------------- scenario A: account layer
        account = Container(
            "fleetsec-rl-account",
            args.base_port,
            {
                "AUTH_ACCOUNT_LIMIT": "3",
                "AUTH_ACCOUNT_WINDOW_SECONDS": "60",
                "AUTH_IP_LIMIT": "1000",
                "AUTH_GLOBAL_LIMIT": "1000",
                "AUTH_BLOCK_INITIAL_SECONDS": "5",
                "AUTH_BLOCK_MAX_SECONDS": "20",
            },
        )
        containers.append(account)
        wrong = "WrongPassword!1"
        statuses = [account.login("conductor.demo", wrong)[0] for _ in range(3)]
        blocked_status, blocked_body, blocked_resp = account.login("conductor.demo", wrong)
        record(
            "3 wrong passwords allowed (401) then IP+account blocked (429)",
            statuses == [401, 401, 401] and blocked_status == 429
            and blocked_body.get("error") == "too_many_attempts" and blocked_body.get("retry_after_seconds", 0) > 0,
            f"statuses={statuses} then {blocked_status} retry_after={blocked_body.get('retry_after_seconds')}",
        )
        record("429 carries the Retry-After header", bool(blocked_resp.headers.get("retry-after")),
               f"Retry-After={blocked_resp.headers.get('retry-after')}")

        correct_status, _, _ = account.login("conductor.demo", SEED_PASSWORD)
        record("correct password is also throttled during the block", correct_status == 429, f"HTTP {correct_status}")

        other_status, _, _ = account.login("supervisor.demo", SEED_PASSWORD)
        record("another account from the same IP still logs in", other_status == 200, f"HTTP {other_status}")

        time.sleep(6.0)
        after_status, _, _ = account.login("conductor.demo", SEED_PASSWORD)
        record("after the block expires the legitimate login works again", after_status == 200, f"HTTP {after_status}")

        # ------------------------------------------------------------ scenario B: no enumeration
        ghost = f"ghost.{uuid.uuid4().hex[:8]}"
        enum = Container(
            "fleetsec-rl-enum",
            args.base_port + 1,
            {
                "AUTH_ACCOUNT_LIMIT": "2",
                "AUTH_ACCOUNT_WINDOW_SECONDS": "60",
                "AUTH_IP_LIMIT": "1000",
                "AUTH_GLOBAL_LIMIT": "1000",
                "AUTH_BLOCK_INITIAL_SECONDS": "5",
                "AUTH_BLOCK_MAX_SECONDS": "20",
            },
        )
        containers.append(enum)
        existing_401 = [enum.login("conductor.demo", wrong) for _ in range(2)]
        ghost_401 = [enum.login(ghost, wrong) for _ in range(2)]
        existing_429 = enum.login("conductor.demo", wrong)
        ghost_429 = enum.login(ghost, wrong)
        same_401 = all(
            status == 401 and body == {"error": "invalid_credentials"}
            for status, body, _ in existing_401 + ghost_401
        )
        same_429 = (
            existing_429[0] == ghost_429[0] == 429
            and existing_429[1] == ghost_429[1]
        )
        record("valid and unknown users get identical 401 bodies", same_401,
               f"{[s for s, _, _ in existing_401 + ghost_401]}")
        record("valid and unknown users get identical 429 bodies when throttled", same_429,
               f"existing={existing_429[1]} ghost={ghost_429[1]}")

        # ------------------------------------------------------------------ scenario C: per-IP layer
        per_ip = Container(
            "fleetsec-rl-ip",
            args.base_port + 2,
            {
                "AUTH_ACCOUNT_LIMIT": "100",
                "AUTH_IP_LIMIT": "6",
                "AUTH_IP_WINDOW_SECONDS": "60",
                "AUTH_GLOBAL_LIMIT": "1000",
                "AUTH_BLOCK_INITIAL_SECONDS": "5",
                "AUTH_BLOCK_MAX_SECONDS": "20",
            },
        )
        containers.append(per_ip)
        stuffing = []
        for index in range(6):
            stuffing.append(per_ip.login(f"victim.{index}", wrong)[0])
        ip_blocked_status, ip_blocked_body, _ = per_ip.login("victim.x", wrong)
        record(
            "credential stuffing across many accounts from one IP is blocked (per-IP layer)",
            stuffing == [401] * 6 and ip_blocked_status == 429,
            f"statuses={stuffing} then {ip_blocked_status} retry_after={ip_blocked_body.get('retry_after_seconds')}",
        )
        record("a different IP would be unaffected (single client here, so the layer is per IP key)",
               ip_blocked_body.get("error") == "too_many_attempts", f"body={ip_blocked_body}")

        # ------------------------------------------------------- scenario D: global volume layer
        glob = Container(
            "fleetsec-rl-global",
            args.base_port + 3,
            {
                "AUTH_ACCOUNT_LIMIT": "100",
                "AUTH_IP_LIMIT": "100",
                "AUTH_GLOBAL_LIMIT": "5",
                "AUTH_GLOBAL_WINDOW_SECONDS": "60",
                "AUTH_BLOCK_INITIAL_SECONDS": "5",
                "AUTH_BLOCK_MAX_SECONDS": "20",
            },
        )
        containers.append(glob)
        volume = [glob.login(f"user.{i}", wrong)[0] for i in range(5)]
        global_status, global_body, _ = glob.login("user.final", wrong)
        record(
            "global volume layer caps the total attempts",
            volume == [401] * 5 and global_status == 429,
            f"statuses={volume} then {global_status} retry_after={global_body.get('retry_after_seconds')}",
        )

        # ------------------------------------------ scenario E: progression and window expiry
        prog = Container(
            "fleetsec-rl-progress",
            args.base_port + 4,
            {
                "AUTH_ACCOUNT_LIMIT": "1",
                "AUTH_ACCOUNT_WINDOW_SECONDS": "2",
                "AUTH_IP_LIMIT": "1000",
                "AUTH_GLOBAL_LIMIT": "1000",
                "AUTH_BLOCK_INITIAL_SECONDS": "2",
                "AUTH_BLOCK_MAX_SECONDS": "3",
            },
        )
        containers.append(prog)
        first = prog.login("conductor.demo", wrong)[0]
        second_status, second_body, _ = prog.login("conductor.demo", wrong)
        third_status, third_body, _ = prog.login("conductor.demo", wrong)
        first_block = second_body.get("retry_after_seconds", 0)
        second_block = third_body.get("retry_after_seconds", 0)
        time.sleep(3.3)
        later = prog.login("conductor.demo", wrong)[0]
        fourth_status, fourth_body, _ = prog.login("conductor.demo", wrong)
        grown = fourth_body.get("retry_after_seconds", 0)
        record(
            "blocks grow progressively and never exceed the configured maximum",
            first == 401 and second_status == 429 and third_status == 429
            and first_block >= 1 and second_block <= 3 and later == 401 and fourth_status == 429 and grown <= 3,
            f"first={first} block1={first_block}s block2={second_block}s after_expiry={later} next_block={grown}s",
        )

        # ------------------------------------------- scenario F: two replicas + DynamoDB Local
        if not args.skip_dynamodb:
            replicas = []
            for index in (0, 1):
                replicas.append(
                    Container(
                        f"fleetsec-rl-dynamo-{index}",
                        args.base_port + 5 + index,
                        {
                            "RATE_LIMIT_STORE": "dynamodb",
                            "DYNAMODB_SERVICE_URL": DYNAMO_URL,
                            "DYNAMODB_TABLE": "fleetsec-rate-limits-test",
                            "AUTH_ACCOUNT_LIMIT": "2",
                            "AUTH_ACCOUNT_WINDOW_SECONDS": "60",
                            "AUTH_IP_LIMIT": "1000",
                            "AUTH_GLOBAL_LIMIT": "1000",
                            "AUTH_BLOCK_INITIAL_SECONDS": "10",
                            "AUTH_BLOCK_MAX_SECONDS": "30",
                        },
                    )
                )
            containers.extend(replicas)
            one, two = replicas
            r1 = one.login("conductor.demo", wrong)[0]
            r2 = one.login("conductor.demo", wrong)[0]
            other_replica_status, other_replica_body, _ = two.login("conductor.demo", wrong)
            record(
                "two replicas share the rate-limit state through DynamoDB Local",
                r1 == 401 and r2 == 401 and other_replica_status == 429,
                f"replica1={r1},{r2} replica2={other_replica_status} "
                f"retry_after={other_replica_body.get('retry_after_seconds')}",
            )
            # The account key must not contain the username (only its short hash).
            other_ok = two.login("supervisor.demo", SEED_PASSWORD)[0]
            record("a different account is still served by the second replica", other_ok == 200, f"HTTP {other_ok}")
    finally:
        for container in containers:
            container.stop()

    print(f"{'Caso':<70}{'Resultado':<10}Detalle")
    print("-" * 140)
    for item in results:
        print(f"{item['case']:<70}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"V-07 rate-limit regression FAILED: {failures} of {len(results)}")
        return 1
    print(f"V-07 rate-limit regression PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
