"""V-07 Missing Rate Limiting (CWE-307) — login has no throttling.

Proves the abuse (unlimited wrong passwords) and, on the hardened build, that the throttle kicks in
while a legitimate login for another seed user still succeeds.
"""

from __future__ import annotations

import json

from common import SEED_PASSWORD, SEED_USERS, http

VULN_ID = "V-07"
TITLE = "Missing Rate Limiting"

ATTEMPTS = 8


def exploit(ctx):
    statuses = []
    for _ in range(ATTEMPTS):
        resp = http(
            "POST",
            ctx.url("/api/v1/auth/login"),
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": SEED_USERS["lockout"], "password": "WrongPassword!1"}),
        )
        statuses.append(resp.status)
        if resp.status == 429:
            break

    if 429 in statuses:
        legit = http(
            "POST",
            ctx.url("/api/v1/auth/login"),
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": SEED_USERS["supervisor"], "password": SEED_PASSWORD}),
        )
        locked = http(
            "POST",
            ctx.url("/api/v1/auth/login"),
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": SEED_USERS["lockout"], "password": SEED_PASSWORD}),
        )
        return False, (
            f"throttled after {statuses.index(429)} failed attempts ({statuses}); "
            f"correct password while locked -> HTTP {locked.status}; "
            f"legit login {SEED_USERS['supervisor']} -> HTTP {legit.status}"
        )

    return True, f"{ATTEMPTS}/{ATTEMPTS} wrong passwords answered without throttling: {statuses}"
