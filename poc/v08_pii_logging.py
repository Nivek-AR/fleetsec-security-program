"""V-08 Logging of PII (CWE-359 / Ley 1581) — driver PII written in plain text at every level."""

from __future__ import annotations

from common import http

VULN_ID = "V-08"
TITLE = "Logging de PII (Ley 1581)"

LEVELS = ("TRACE", "DEBUG", "INFO", "WARN", "ERROR")
PII = ("ana.torres@example.test", "1000000001", "+573000000001")


def exploit(ctx):
    ctx_driver_id = 1
    resp = http("GET", ctx.url("/api/v1/drivers/1"), headers=ctx.auth("driver"))
    if resp.status != 200:
        return False, f"driver read answered HTTP {resp.status}"

    if ctx.logs_file is None:
        return False, "no log file supplied (pass --logs-vulnerable / --logs-secure)"
    if not ctx.logs_file.exists():
        return False, f"log file not found: {ctx.logs_file}"

    lines = ctx.logs_file.read_text(encoding="utf-8", errors="replace").splitlines()
    exposed = {}
    for line in lines:
        for level in LEVELS:
            if f"level={level}" in line and any(value in line for value in PII):
                exposed.setdefault(level, line.strip()[:160])

    if len(exposed) == len(LEVELS):
        return True, (
            "plain-text personal data (name, document, email, phone) at all five levels: "
            + ", ".join(LEVELS)
        )

    identifier_levels = sorted(
        {
            level
            for line in lines
            for level in LEVELS
            if f"level={level}" in line and f"driver_id={ctx_driver_id}" in line
        }
    )
    if not exposed:
        return False, (
            "no personal data in logs at any level; only the non-sensitive identifier "
            f"driver_id={ctx_driver_id} is logged at {len(identifier_levels)}/5 levels"
        )
    return False, f"partial exposure at {sorted(exposed)}"

