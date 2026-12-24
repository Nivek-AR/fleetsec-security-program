"""V-08 Logging of PII (CWE-359 / Ley 1581) — driver PII written in plain text at every level."""

from __future__ import annotations

from common import http

VULN_ID = "V-08"
TITLE = "Logging de PII (Ley 1581)"

LEVELS = ("TRACE", "DEBUG", "INFO", "WARN", "ERROR")
PII = ("ana.torres@example.test", "1000000001", "+573000000001")


def exploit(ctx):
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
            "plain-text PII at all five levels ("
            + ", ".join(LEVELS)
            + f"); sample: {exposed['INFO']}"
        )

    redacted = sum(1 for line in lines if "[REDACTED]" in line)
    if not exposed:
        return False, f"no plain-text PII at any level; redacted markers in log: {redacted}"
    return False, f"partial exposure at {sorted(exposed)}; redacted markers: {redacted}"
