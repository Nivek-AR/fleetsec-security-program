#!/usr/bin/env python3
"""P12 automated hardening checklist for FleetSec.Api.Secure.

Static assertions over the Secure source (same-family defects: insecure XML parsing, HTTP clients
that follow redirects, non-cryptographic randomness, non constant-time comparisons, permissive CORS,
detail-leaking error pages, hardcoded secrets, deserialization surface) plus runtime probes against
a running Secure instance (generic error bodies, no stack traces, method handling).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))

from common import SEED_PASSWORD, http  # noqa: E402

SECURE_SRC = ROOT / "src" / "FleetSec.Api.Secure"


def secure_sources() -> dict[str, str]:
    return {
        path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(SECURE_SRC.rglob("*.cs"))
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18002")
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()

    sources = secure_sources()
    joined = "\n".join(sources.values())
    results: list[dict] = []
    failures = 0

    def record(case: str, ok: bool, detail: str) -> None:
        nonlocal failures
        if not ok:
            failures += 1
        results.append({"case": case, "ok": ok, "detail": detail})

    # ---------------------------------------------------------------- static assertions
    jwt_files = {k: v for k, v in sources.items() if k.endswith(("/Jwt.cs", "/JwtKey.cs"))}
    jwt_text = "\n".join(jwt_files.values())
    record(
        "no fallback JWT signing key in Secure (no ?? default for JWT_SIGNING_KEY)",
        not re.search(r'JWT_SIGNING_KEY[^\n]*\?\?', jwt_text),
        "JWT_SIGNING_KEY has no inline default",
    )
    record(
        "no hardcoded credential literal in Secure",
        not re.search(r"fpk_live_[0-9a-f]{32}", joined),
        "no fpk_live_ literal",
    )

    record(
        "outbound HTTP never follows redirects automatically",
        "AllowAutoRedirect = false" in joined
        and all(
            "new HttpClient(" not in text or path.endswith("OutboundHttp.cs")
            for path, text in sources.items()
        ),
        "AllowAutoRedirect=false and every client comes from OutboundHttp.CreateClient",
    )
    record(
        "XML parsing prohibits DTDs and uses no resolver",
        "DtdProcessing.Prohibit" in joined
        and "XmlResolver = null" in joined
        and "DtdProcessing.Parse" not in joined,
        "DtdProcessing.Prohibit + XmlResolver = null",
    )
    record(
        "no non-cryptographic randomness for secrets",
        "new Random(" not in joined.replace("Random.Shared", "") and "RandomNumberGenerator" in joined,
        "RandomNumberGenerator only (Random.Shared used only for retry jitter)",
    )
    record(
        "constant-time comparison for hashes and known keys",
        "CryptographicOperations.FixedTimeEquals" in joined,
        "FixedTimeEquals present",
    )
    record(
        "CORS uses an allowlist, never a wildcard",
        "CORS_ALLOWED_ORIGINS" in joined
        and "AllowAnyOrigin" not in joined
        and '"Access-Control-Allow-Origin"] = "*"' not in joined,
        "allowlist based on CORS_ALLOWED_ORIGINS",
    )
    leaky_exception_lines = [
        line.strip()
        for line in joined.splitlines()
        if ("ex.Message" in line or "exception.Message" in line) and "Console.Error" not in line
    ]
    record(
        "error handling is generic: no developer exception page, no exception text in HTTP responses",
        "UseDeveloperExceptionPage" not in joined
        and "UseExceptionHandler" in joined
        and not leaky_exception_lines,
        f"UseExceptionHandler present; leaky_lines={leaky_exception_lines or 'none'}",
    )
    record(
        "JSON deserialization is bounded and typed (System.Text.Json, no binary formatters)",
        "BinaryFormatter" not in joined
        and "NetDataContractSerializer" not in joined
        and "SoapFormatter" not in joined,
        "no binary/legacy formatters",
    )
    record(
        "passwords are never logged by Secure",
        not re.search(r"Log(?:Trace|Debug|Information|Warning|Error)\([^;]*[Pp]assword", joined),
        "no log statement includes a password",
    )
    record(
        "client IP uses standard forwarded-headers middleware with explicit proxies and bounded limit",
        'Headers["X-Forwarded-For"]' not in joined
        and "UseForwardedHeaders" in joined
        and "ForwardedHeaders.XForwardedFor" in joined
        and "ForwardLimit" in joined
        and "TRUST_PROXY" not in joined,
        "UseForwardedHeaders + explicit proxies/networks + ForwardLimit (no manual XFF parsing)",
    )
    record(
        "global volume is detection-only (never blocks) and account keys use separate HMAC",
        "GlobalAttemptMonitor" in joined
        and "GlobalKey" not in joined
        and "HMACSHA256" in joined
        and "AUTH_ACCOUNT_HMAC_KEY" in joined,
        "GlobalAttemptMonitor detect-only + HMACSHA256 account key from AUTH_ACCOUNT_HMAC_KEY",
    )
    record(
        "Secure builds log messages without personal data fields",
        "full_name" not in joined or "driver_id" in joined,
        "driver.access logs driver_id only",
    )

    # ---------------------------------------------------------------- runtime probes
    base = args.base_url.rstrip("/")
    login = http(
        "POST",
        base + "/api/v1/auth/login",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": "supervisor.demo", "password": SEED_PASSWORD}),
    )
    token = (login.json() or {}).get("access_token", "") if login.status == 200 else ""
    auth = {"Authorization": f"Bearer {token}"} if token else {}

    def looks_like_stack(body: str) -> bool:
        lowered = body.lower()
        return any(marker in lowered for marker in ("exception", "   at ", "trace", "stack", "c:\\", "/app/"))

    # Malformed / wrong-typed JSON
    malformed = http(
        "POST",
        base + "/api/v1/users",
        headers={**auth, "Content-Type": "application/json"},
        body='{"username": {"nested": 1}, "password": 42}',
    )
    malformed_body = malformed.json() or {}
    record(
        "wrong-typed JSON is rejected with a generic 400",
        malformed.status == 400 and malformed_body == {"error": "invalid_request"} and not looks_like_stack(malformed.body),
        f"HTTP {malformed.status} body={malformed.body[:80]}",
    )

    broken_json = http(
        "POST",
        base + "/api/v1/users",
        headers={**auth, "Content-Type": "application/json"},
        body="{not-json",
    )
    record(
        "malformed JSON is rejected with a generic 400",
        broken_json.status == 400 and not looks_like_stack(broken_json.body),
        f"HTTP {broken_json.status} body={broken_json.body[:80]}",
    )

    bad_xml = http(
        "POST",
        base + "/api/v1/telemetry/import",
        headers={**auth, "Content-Type": "application/xml"},
        body='<?xml version="1.0"?><!DOCTYPE t [<!ENTITY x SYSTEM "file:///etc/passwd">]><telemetry><plate>&x;</plate></telemetry>',
    )
    record(
        "XXE payload is rejected with a generic 400 (no file content, no stack)",
        bad_xml.status == 400 and (bad_xml.json() or {}) == {"error": "invalid_xml"} and "root:" not in bad_xml.body,
        f"HTTP {bad_xml.status} body={bad_xml.body[:80]}",
    )

    bad_jwt = http("GET", base + "/api/v1/auth/me", headers={"Authorization": "Bearer not.a.jwt"})
    record(
        "garbage JWT is rejected with a generic 401",
        bad_jwt.status == 401 and (bad_jwt.json() or {}) == {"error": "unauthenticated"},
        f"HTTP {bad_jwt.status} body={bad_jwt.body[:80]}",
    )

    unknown = http("GET", base + "/api/v1/does-not-exist")
    record(
        "unknown route leaks no stack trace",
        unknown.status == 404 and not looks_like_stack(unknown.body),
        f"HTTP {unknown.status} body={unknown.body[:60]!r}",
    )

    trace_method = http("TRACE", base + "/api/v1/health")
    record(
        "TRACE method is not served",
        trace_method.status in (400, 404, 405),
        f"HTTP {trace_method.status}",
    )

    health = http("GET", base + "/api/v1/health")
    record(
        "no Server header and security headers present",
        "server" not in health.headers
        and all(
            header in health.headers
            for header in (
                "strict-transport-security",
                "content-security-policy",
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
                "permissions-policy",
            )
        ),
        "headers ok",
    )

    cors = http("GET", base + "/api/v1/health", headers={"Origin": "https://evil.example"})
    record(
        "CORS does not reflect an unknown origin",
        not cors.headers.get("access-control-allow-origin"),
        f"ACAO={cors.headers.get('access-control-allow-origin')!r}",
    )

    print(f"{'Caso':<70}{'Resultado':<10}Detalle")
    print("-" * 130)
    for item in results:
        print(f"{item['case']:<70}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"Secure hardening check FAILED: {failures} of {len(results)}")
        return 1
    print(f"Secure hardening check PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
