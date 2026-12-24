"""V-11 CORS misconfiguration (CWE-942) — bonus. Any Origin is reflected with credentials allowed."""

from __future__ import annotations

from common import http

VULN_ID = "V-11"
TITLE = "CORS mal configurado"

EVIL_ORIGIN = "https://evil.example"


def exploit(ctx):
    resp = http("GET", ctx.url("/api/v1/health"), headers={"Origin": EVIL_ORIGIN})
    allow_origin = resp.headers.get("access-control-allow-origin", "")
    allow_credentials = resp.headers.get("access-control-allow-credentials", "")
    if allow_origin == EVIL_ORIGIN and allow_credentials.lower() == "true":
        return True, f"Origin {EVIL_ORIGIN} reflected with Access-Control-Allow-Credentials: true"
    return False, (
        f"evil origin not allowed: Access-Control-Allow-Origin={allow_origin!r} "
        f"Access-Control-Allow-Credentials={allow_credentials!r}"
    )
