#!/usr/bin/env python3
"""B4-22 regression: duplicate user creation returns 409 without leaking usernames.

- Legitimate create returns 201 (role driver) and repeating it returns 409 with the exact body.
- Ten simultaneous creates for one new username produce exactly one 201 and nine 409 responses.
- The admin user list contains exactly one entry for the concurrent username.
- A body carrying a role field still returns 400 role_not_assignable.
- Secure logs record the fixed conflict marker and never the usernames generated here.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))

from common import SEED_PASSWORD, http, unique_suffix  # noqa: E402

CONFLICT_BODY = '{"error":"username_taken"}'


def token(base_url, username, password=SEED_PASSWORD):
    response = http(
        "POST",
        base_url.rstrip("/") + "/api/v1/auth/login",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": username, "password": password}),
    )
    if response.status == 200:
        return (response.json() or {}).get("access_token", "")
    return ""


def compose_logs(service: str) -> str:
    result = subprocess.run(
        ["docker", "compose", "logs", "--no-log-prefix", service],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )
    return result.stdout + result.stderr


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18002")
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()
    base = args.base_url.rstrip("/")

    supervisor_token = token(base, "supervisor.demo")
    admin_token = token(base, "admin.demo")

    legit_username = f"regress.dup.{unique_suffix()}"
    concurrent_username = f"regress.race.{unique_suffix()}"
    role_username = f"regress.role.{unique_suffix()}"
    generated_usernames = (legit_username, concurrent_username, role_username)

    def auth(value):
        return {"Authorization": f"Bearer {value}"} if value else {}

    def create(username, extra_fields=None):
        payload = {
            "username": username,
            "password": SEED_PASSWORD,
            "display_name": "Regression Demo (ficticio)",
        }
        if extra_fields:
            payload.update(extra_fields)
        return http(
            "POST",
            base + "/api/v1/users",
            headers={**auth(supervisor_token), "Content-Type": "application/json"},
            body=json.dumps(payload),
            timeout=35,
        )

    results = []
    failures = 0

    def record(case: str, ok: bool, detail: str) -> None:
        nonlocal failures
        if not ok:
            failures += 1
        results.append({"case": case, "ok": ok, "detail": detail})

    def run_check(case, fn):
        try:
            ok, detail = fn()
        except Exception as exc:  # noqa: BLE001 - a crashed check is a failed check
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        record(case, ok, detail)

    def legit_create():
        response = create(legit_username)
        data = response.json() or {}
        return (
            response.status == 201 and data.get("role") == "driver",
            f"HTTP {response.status} role={data.get('role')}",
        )

    def duplicate_create():
        response = create(legit_username)
        return (
            response.status == 409 and response.body == CONFLICT_BODY,
            f"HTTP {response.status} exact_body={response.body == CONFLICT_BODY}",
        )

    def concurrent_create():
        barrier = threading.Barrier(10)
        outcomes = [None] * 10

        def worker(index):
            try:
                barrier.wait(timeout=30)
                response = create(concurrent_username)
                outcomes[index] = (response.status, response.body)
            except Exception as exc:  # noqa: BLE001 - a worker failure is a failed check
                outcomes[index] = (None, f"{type(exc).__name__}: {exc}")

        threads = [
            threading.Thread(target=worker, args=(index,)) for index in range(10)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        statuses = [status for status, _ in outcomes]
        bodies_ok = True
        for status, body in outcomes:
            if status == 409:
                if body != CONFLICT_BODY:
                    bodies_ok = False
            elif status == 201:
                data = json.loads(body) if body else {}
                if (
                    data.get("username") != concurrent_username
                    or data.get("role") != "driver"
                ):
                    bodies_ok = False
            else:
                bodies_ok = False
        other = len(statuses) - statuses.count(201) - statuses.count(409)
        return (
            statuses.count(201) == 1
            and statuses.count(409) == 9
            and other == 0
            and bodies_ok,
            f"201={statuses.count(201)} 409={statuses.count(409)} "
            f"other={other} all_bodies_ok={bodies_ok}",
        )

    def admin_list_single():
        response = http(
            "GET",
            base + "/api/v1/admin/users",
            headers=auth(admin_token),
        )
        items = (response.json() or {}).get("items", [])
        matches = [item for item in items if item.get("username") == concurrent_username]
        return (
            response.status == 200
            and len(matches) == 1
            and matches[0].get("role") == "driver",
            f"HTTP {response.status} matches={len(matches)}",
        )

    def role_rejected():
        response = create(role_username, {"role": "admin"})
        data = response.json() or {}
        return (
            response.status == 400 and data.get("error") == "role_not_assignable",
            f"HTTP {response.status} error={data.get('error')}",
        )

    def logs_clean():
        logs = compose_logs("secure")
        has_marker = "users.create conflict" in logs
        leaked = [name for name in generated_usernames if name in logs]
        return (
            has_marker and not leaked,
            f"conflict_marker={has_marker} leaked_usernames={len(leaked)}",
        )

    run_check("alta legítima de usuario -> 201 con role driver", legit_create)
    run_check("mismo username de nuevo -> 409 con cuerpo exacto", duplicate_create)
    run_check(
        "10 altas simultáneas -> una 201 y nueve 409 sin reintentos",
        concurrent_create,
    )
    run_check(
        "admin lista exactamente un usuario con el username concurrente",
        admin_list_single,
    )
    run_check(
        "body con campo role -> 400 role_not_assignable",
        role_rejected,
    )
    run_check(
        "logs secure contienen users.create conflict sin usernames generados",
        logs_clean,
    )

    print(f"{'Caso':<78}{'Resultado':<10}Detalle")
    print("-" * 140)
    for item in results:
        print(
            f"{item['case']:<78}{'PASS' if item['ok'] else 'FAIL':<10}"
            f"{item['detail']}"
        )

    if args.json_output:
        Path(args.json_output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_output).write_text(
            json.dumps(results, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    print()
    if failures:
        print(
            f"B4-22 duplicate-user regression FAILED: {failures} of {len(results)}"
        )
        return 1
    print(f"B4-22 duplicate-user regression PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
