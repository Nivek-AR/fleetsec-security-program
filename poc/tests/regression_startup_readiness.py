#!/usr/bin/env python3
"""Startup and readiness regression for DynamoDB-backed Secure.

Proves the enterprise startup contract in the lab:
- Compose orders DynamoDB Local (real API healthcheck) -> idempotent table/TTL initializer ->
  Secure, and Secure's compose healthcheck uses the ready endpoint.
- The local initializer creates the table/TTL once and is idempotent on a second run.
- Secure source performs no DynamoDB table administration operations.
- The application starts with DynamoDB down, stays live, becomes ready in degraded mode and
  keeps serving logins with the bounded local fallback.
- A missing table leaves the process live but not ready (HTTP 503) and the background monitor
  returns it to ready after the table is created, without restarting the container.
- A permission error is classified permanent/not-ready and returns to ready after correction
  (covered in the .NET readiness tests too).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from common import SEED_PASSWORD, count_log_events, ensure_dynamo_table, http  # noqa: E402
from regression_rate_limit import Container, DYNAMO_URL  # noqa: E402


def run(cmd: list[str], timeout: int = 60):
    return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout)


def inspect(container: str) -> dict:
    proc = run(["docker", "inspect", container])
    if proc.returncode != 0:
        raise RuntimeError(f"docker inspect failed for {container}: {proc.stderr.strip()[:300]}")
    return json.loads(proc.stdout)[0]


def parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def wait_ready(
    base_url: str,
    status: int,
    body_status: str | None = None,
    timeout: float = 15.0,
) -> tuple[int, dict]:
    deadline = time.time() + timeout
    last_status, last_body = 0, {}
    while time.time() < deadline:
        try:
            response = http("GET", base_url + "/api/v1/health/ready", timeout=3)
            last_status, last_body = response.status, response.json() or {}
            if response.status == status and (body_status is None or last_body.get("status") == body_status):
                return last_status, last_body
        except Exception as exc:  # noqa: BLE001
            last_status, last_body = 0, {"error": f"{type(exc).__name__}: {exc}"}
        time.sleep(0.25)
    raise AssertionError(
        f"ready status {status} body_status {body_status} not reached (last={last_status} body={last_body})"
    )


def login_status(base_url: str, username: str, password: str) -> tuple[int, dict]:
    response = http(
        "POST",
        base_url + "/api/v1/auth/login",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": username, "password": password}),
    )
    return response.status, response.json() or {}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()

    results: list[dict] = []
    failures = 0
    containers: list[Container] = []

    def record(case: str, ok: bool, detail: str) -> None:
        nonlocal failures
        if not ok:
            failures += 1
        results.append({"case": case, "ok": ok, "detail": detail})

    def check(case: str, fn) -> None:
        try:
            ok, detail = fn()
            record(case, ok, detail)
        except Exception as exc:  # noqa: BLE001
            record(case, False, f"{type(exc).__name__}: {exc}")

    try:
        config_proc = run(["docker", "compose", "config", "--format", "json"])
        config = json.loads(config_proc.stdout) if config_proc.returncode == 0 else {}
        services = config.get("services") or {}

        def condition(service: str, dependency: str):
            deps = (services.get(service) or {}).get("depends_on") or {}
            return (deps.get(dependency) or {}).get("condition")

        check(
            "compose orders DynamoDB healthy -> initializer success -> Secure and uses real API/ready healthchecks",
            lambda: (
                condition("dynamodb-init", "dynamodb-local") == "service_healthy"
                and condition("secure", "dynamodb-local") == "service_healthy"
                and condition("secure", "dynamodb-init") == "service_completed_successfully"
                and "ListTables" in " ".join((services.get("dynamodb-local") or {}).get("healthcheck", {}).get("test", []))
                and "ready" in " ".join((services.get("secure") or {}).get("healthcheck", {}).get("test", []))
                and ((services.get("secure") or {}).get("environment") or {}).get("RATE_LIMIT_STORE") == "dynamodb",
                "dependencies and healthchecks match the ordered startup contract",
            ),
        )

        def cold_timeline():
            local = inspect("fleetsec-dynamodb-local")
            init = inspect("fleetsec-dynamodb-init")
            secure = inspect("fleetsec-secure")
            init_state = init.get("State") or {}
            local_health = ((local.get("State") or {}).get("Health") or {}).get("Status")
            secure_health = ((secure.get("State") or {}).get("Health") or {}).get("Status")
            secure_started = parse_time(secure["State"]["StartedAt"])
            init_finished = parse_time(init_state["FinishedAt"])
            init_logs = run(["docker", "logs", "fleetsec-dynamodb-init"]).stdout + run(
                ["docker", "logs", "fleetsec-dynamodb-init"]
            ).stderr
            ok = (
                init_state.get("Status") == "exited"
                and init_state.get("ExitCode") == 0
                and local_health == "healthy"
                and secure_health == "healthy"
                and secure_started >= init_finished
                and "result=created" in init_logs
                and "ttl=enabled" in init_logs
            )
            return ok, (
                f"init_exit={init_state.get('ExitCode')} local={local_health} secure={secure_health} "
                f"init_finished={init_state.get('FinishedAt')} secure_started={secure.get('State', {}).get('StartedAt')} "
                f"init_logged_created={'result=created' in init_logs}"
            )

        check("cold stack started DynamoDB Local healthy, initializer succeeded before Secure and Secure is ready", cold_timeline)

        def initializer_idempotent():
            table = f"fleetsec-startup-init-{uuid.uuid4().hex[:8]}"
            first = ensure_dynamo_table(table)
            second = ensure_dynamo_table(table)
            ok = (
                "result=created" in first
                and "ttl=enabled" in first
                and "result=existing" in second
                and "ttl=already_enabled" in second
            )
            return ok, f"first={first.splitlines()[:1]} second={second.splitlines()[:1]}"

        check("table initializer creates table and TTL once and is idempotent", initializer_idempotent)

        def no_admin_operations():
            forbidden = re.compile(
                r"\b(CreateTable|DescribeTable|UpdateTable|DeleteTable|ListTables|UpdateTimeToLive|DescribeTimeToLive)\b"
            )
            hits = []
            for path in (ROOT / "src" / "FleetSec.Api.Secure").rglob("*.cs"):
                if "/bin/" in path.as_posix() or "/obj/" in path.as_posix():
                    continue
                if forbidden.search(path.read_text(encoding="utf-8", errors="replace")):
                    hits.append(path.relative_to(ROOT).as_posix())
            return not hits, f"admin_operation_hits={hits or 'none'}"

        check("Secure source performs no DynamoDB table administration operations", no_admin_operations)

        def degraded_startup():
            name = "fleetsec-startup-degraded"
            degraded = Container(
                name,
                18065,
                {
                    "RATE_LIMIT_STORE": "dynamodb",
                    "DYNAMODB_SERVICE_URL": "http://127.0.0.1:9",
                    "DYNAMODB_TABLE": f"fleetsec-startup-unreachable-{uuid.uuid4().hex[:8]}",
                    "AUTH_DYNAMO_TIMEOUT_MS": "500",
                    "AUTH_DYNAMO_MAX_RETRIES": "0",
                    "AUTH_DYNAMO_BREAKER_SECONDS": "30",
                    "AUTH_IP_LIMIT": "1000",
                    "AUTH_IP_ACCOUNT_LIMIT": "1000",
                    "AUTH_ACCOUNT_LIMIT": "1000",
                    "AUTH_GLOBAL_LIMIT": "1000",
                },
            )
            containers.append(degraded)
            live = http("GET", degraded.base_url + "/api/v1/health/live")
            ready_status, ready_body = wait_ready(degraded.base_url, 200, "degraded", timeout=10)
            login, login_body = login_status(degraded.base_url, "supervisor.demo", SEED_PASSWORD)
            logs = degraded.logs()
            ok = (
                live.status == 200
                and ready_status == 200
                and ready_body.get("ready") is True
                and ready_body.get("status") == "degraded"
                and login == 200
                and bool(login_body.get("access_token"))
                and count_log_events(logs, "auth.rate_limit.degraded") == 1
                and "auth.rate_limit.recovered" not in logs
            )
            return ok, (
                f"live={live.status} ready={ready_status}:{ready_body.get('status')} login={login} "
                f"degraded_events={count_log_events(logs, 'auth.rate_limit.degraded')}"
            )

        check("app starts with DynamoDB down, is live and ready in degraded mode, and serves login", degraded_startup)

        def missing_table_then_recovery():
            table = f"fleetsec-startup-missing-{uuid.uuid4().hex[:8]}"
            name = "fleetsec-startup-missing"
            missing = Container(
                name,
                18066,
                {
                    "RATE_LIMIT_STORE": "dynamodb",
                    "DYNAMODB_SERVICE_URL": DYNAMO_URL,
                    "DYNAMODB_TABLE": table,
                    "AUTH_DYNAMO_TIMEOUT_MS": "3000",
                    "AUTH_DYNAMO_MAX_RETRIES": "0",
                    "AUTH_DYNAMO_BREAKER_SECONDS": "30",
                    "AUTH_IP_LIMIT": "1000",
                    "AUTH_IP_ACCOUNT_LIMIT": "1000",
                    "AUTH_ACCOUNT_LIMIT": "1000",
                    "AUTH_GLOBAL_LIMIT": "1000",
                },
            )
            containers.append(missing)
            before = inspect(name)
            live = http("GET", missing.base_url + "/api/v1/health/live")
            not_ready_status, not_ready_body = wait_ready(missing.base_url, 503, "not_ready", timeout=10)
            logs_before = missing.logs()
            ensure_dynamo_table(table)
            ready_status, ready_body = wait_ready(missing.base_url, 200, "ready", timeout=15)
            after = inspect(name)
            login, _ = login_status(missing.base_url, "supervisor.demo", SEED_PASSWORD)
            same_container = (
                before.get("Id") == after.get("Id")
                and before.get("State", {}).get("StartedAt") == after.get("State", {}).get("StartedAt")
            )
            readiness_logged = (
                "auth.rate_limit.readiness" in logs_before
                and "operation=read state=permanent reason=configuration" in logs_before
                and "operation=write state=permanent reason=configuration" in logs_before
                and "operation=delete state=permanent reason=configuration" in logs_before
                and "__fleetsec_probe__" not in logs_before
                and table not in logs_before
            )
            ready_payload_has_no_infrastructure = set(not_ready_body.keys()) == {
                "status", "ready", "service", "version"
            }
            ok = (
                live.status == 200
                and not_ready_status == 503
                and not_ready_body.get("ready") is False
                and not_ready_body.get("status") == "not_ready"
                and ready_payload_has_no_infrastructure
                and readiness_logged
                and ready_status == 200
                and ready_body.get("ready") is True
                and ready_body.get("status") == "ready"
                and same_container
                and login == 200
            )
            return ok, (
                f"live={live.status} not_ready={not_ready_status}:{not_ready_body.get('status')} "
                f"infra_hidden={ready_payload_has_no_infrastructure} readiness_logged={readiness_logged} "
                f"recovered={ready_status}:{ready_body.get('status')} same_container={same_container} login={login}"
            )

        check("missing table is live but not ready, and recovery to ready happens without restart", missing_table_then_recovery)
    finally:
        for container in containers:
            container.stop()

    print(f"{'Caso':<92}{'Resultado':<10}Detalle")
    print("-" * 170)
    for item in results:
        print(f"{item['case']:<92}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"Startup/readiness regression FAILED: {failures} of {len(results)}")
        return 1
    print(f"Startup/readiness regression PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
