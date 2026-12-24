"""V-12 Missing security headers (CWE-693) — bonus."""

from __future__ import annotations

from common import SENSITIVE_HEADERS, http

VULN_ID = "V-12"
TITLE = "Cabeceras de seguridad ausentes"


def exploit(ctx):
    resp = http("GET", ctx.url("/api/v1/health"))
    missing = [header for header in SENSITIVE_HEADERS if header not in resp.headers]
    server = resp.headers.get("server", "")
    if missing or server:
        return True, (
            f"missing headers: {', '.join(missing) or 'none'}; "
            f"Server header: {server or 'absent'}"
        )
    return False, f"all {len(SENSITIVE_HEADERS)} security headers present and Server header absent"
