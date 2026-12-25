#!/usr/bin/env python3
"""Legitimate-flow tests: the hardened build must keep serving every normal flow.

Each check asserts an observable effect of a rule (status code + body field), covers the seed
users, and never inspects internal storage. Exit code 0 only when every flow passes.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from common import SEED_PASSWORD, SENSITIVE_HEADERS, http, unique_suffix  # noqa: E402

ALLOWED_ORIGIN = "https://app.fleetsec.example.test"


def login(base_url, username, password=SEED_PASSWORD):
    return http(
        "POST",
        base_url + "/api/v1/auth/login",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": username, "password": password}),
    )


def token(base_url, username, password=SEED_PASSWORD):
    resp = login(base_url, username, password)
    return (resp.json() or {}).get("access_token") if resp.status == 200 else None


def check(checks, name, fn):
    try:
        ok, evidence = fn()
    except Exception as exc:  # noqa: BLE001 - a crashed check is a failed check
        ok, evidence = False, f"{type(exc).__name__}: {exc}"
    checks.append((name, ok, evidence))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:18002")
    parser.add_argument("--expect-service", default="FleetSec.Api.Secure")
    parser.add_argument("--diag-url", default="http://diag-sim:8080/status")
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()
    base = args.base_url.rstrip("/")

    driver_token = token(base, "conductor.demo")
    supervisor_token = token(base, "supervisor.demo")
    admin_token = token(base, "admin.demo")

    def auth(t):
        return {"Authorization": f"Bearer {t}"} if t else {}

    def health():
        r = http("GET", base + "/api/v1/health")
        data = r.json() or {}
        return (
            r.status == 200 and data.get("service") == args.expect_service,
            f"HTTP {r.status} service={data.get('service')}",
        )

    def openapi():
        r = http("GET", base + "/api/v1/openapi.yaml")
        return (r.status == 200 and "openapi: 3.0.3" in r.body, f"HTTP {r.status} bytes={len(r.body)}")

    def login_ok():
        r = login(base, "conductor.demo")
        data = r.json() or {}
        return (
            r.status == 200 and data.get("role") == "driver" and bool(data.get("access_token")),
            f"HTTP {r.status} role={data.get('role')}",
        )

    def login_wrong():
        r = login(base, "conductor.demo", "NotThePassword!1")
        return (r.status == 401, f"HTTP {r.status}")

    def me():
        r = http("GET", base + "/api/v1/auth/me", headers=auth(driver_token))
        data = r.json() or {}
        return (
            r.status == 200 and data.get("username") == "conductor.demo" and data.get("role") == "driver",
            f"HTTP {r.status} {data}",
        )

    def vehicles_ok():
        r = http("GET", base + "/api/v1/vehicles?plate=FLT001", headers=auth(driver_token))
        items = (r.json() or {}).get("items", [])
        return (
            r.status == 200 and len(items) == 1 and items[0].get("plate") == "FLT001",
            f"HTTP {r.status} items={[i.get('plate') for i in items]}",
        )

    def vehicles_bad_plate():
        r = http(
            "GET",
            base + "/api/v1/vehicles?plate=" + quote("'; DROP TABLE users;--", safe=""),
            headers=auth(driver_token),
        )
        return (r.status in (400, 200) and r.status == 400, f"HTTP {r.status} body={r.body[:80]}")

    def driver_own():
        r = http("GET", base + "/api/v1/drivers/1", headers=auth(driver_token))
        data = r.json() or {}
        return (
            r.status == 200 and data.get("email") == "ana.torres@example.test",
            f"HTTP {r.status} email=a***@example.test (matched)",
        )

    def driver_other_forbidden():
        r = http("GET", base + "/api/v1/drivers/2", headers=auth(driver_token))
        return (r.status == 403, f"HTTP {r.status}")

    def report_ok():
        r = http(
            "GET",
            base + "/api/v1/reports/download?file=fleet-summary-2026-12.csv",
            headers=auth(driver_token),
        )
        return (r.status == 200 and "FLT001" in r.body, f"HTTP {r.status} bytes={len(r.body)}")

    def diagnostics_allowed():
        r = http(
            "GET",
            base + "/api/v1/diagnostics/fetch?url=" + quote(args.diag_url, safe=""),
            headers=auth(driver_token),
        )
        data = r.json() or {}
        return (r.status == 200 and "ok" in str(data.get("body", "")), f"HTTP {r.status}")

    def telemetry_ok():
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<telemetry><plate>FLT001</plate><speed>88</speed><odometer>120350</odometer></telemetry>"
        )
        r = http(
            "POST",
            base + "/api/v1/telemetry/import",
            headers={**auth(driver_token), "Content-Type": "application/xml"},
            body=xml,
        )
        data = r.json() or {}
        return (
            r.status == 200 and data.get("imported") is True and data.get("speed") == 88,
            f"HTTP {r.status} {data}",
        )

    def users_create_legit():
        username = f"legit.{unique_suffix()}"
        r = http(
            "POST",
            base + "/api/v1/users",
            headers={**auth(supervisor_token), "Content-Type": "application/json"},
            body=json.dumps(
                {"username": username, "password": SEED_PASSWORD, "display_name": "Legit Demo (ficticio)"}
            ),
        )
        data = r.json() or {}
        created_login = login(base, username).status if r.status == 201 else None
        return (
            r.status == 201 and data.get("role") == "driver" and created_login == 200,
            f"HTTP {r.status} role={data.get('role')} login={created_login}",
        )

    def users_role_rejected():
        r = http(
            "POST",
            base + "/api/v1/users",
            headers={**auth(supervisor_token), "Content-Type": "application/json"},
            body=json.dumps(
                {
                    "username": f"blocked.{unique_suffix()}",
                    "password": SEED_PASSWORD,
                    "role": "admin",
                }
            ),
        )
        return (r.status == 400, f"HTTP {r.status} body={r.body[:80]}")

    def admin_list_admin():
        r = http("GET", base + "/api/v1/admin/users", headers=auth(admin_token))
        items = (r.json() or {}).get("items", [])
        return (r.status == 200 and len(items) >= 3, f"HTTP {r.status} items={len(items)}")

    def admin_list_supervisor():
        r = http("GET", base + "/api/v1/admin/users", headers=auth(supervisor_token))
        return (r.status == 403, f"HTTP {r.status}")

    def payments():
        r = http("GET", base + "/api/v1/fleet/payments", headers=auth(driver_token))
        data = r.json() or {}
        upstream = data.get("upstream") or {}
        return (
            r.status == 200 and data.get("upstream_status") == 200 and upstream.get("currency") == "COP",
            f"HTTP {r.status} upstream_status={data.get('upstream_status')}",
        )

    def redirect_relative():
        r = http("GET", base + "/api/v1/auth/redirect?next=" + quote("/api/v1/health", safe=""))
        return (r.status == 302 and r.headers.get("location") == "/api/v1/health", f"HTTP {r.status} Location={r.headers.get('location')}")

    def redirect_external():
        r = http(
            "GET",
            base + "/api/v1/auth/redirect?next=" + quote("https://evil.example/phish", safe=""),
        )
        return (r.status == 400, f"HTTP {r.status}")

    def cors_allowed_origin():
        r = http("GET", base + "/api/v1/health", headers={"Origin": ALLOWED_ORIGIN})
        return (
            r.headers.get("access-control-allow-origin") == ALLOWED_ORIGIN
            and r.headers.get("access-control-allow-credentials") == "true",
            f"ACAO={r.headers.get('access-control-allow-origin')}",
        )

    def cors_unknown_origin():
        r = http("GET", base + "/api/v1/health", headers={"Origin": "https://evil.example"})
        return (not r.headers.get("access-control-allow-origin"), f"ACAO={r.headers.get('access-control-allow-origin')!r}")

    def security_headers():
        r = http("GET", base + "/api/v1/health")
        missing = [h for h in SENSITIVE_HEADERS if h not in r.headers]
        return (not missing and "server" not in r.headers, f"missing={missing} server={r.headers.get('server')!r}")

    def unauthenticated_is_json():
        r = http("GET", base + "/api/v1/vehicles?plate=FLT001")
        return (r.status == 401 and (r.json() or {}).get("error") == "unauthenticated", f"HTTP {r.status} body={r.body[:80]}")

    checks = []
    check(checks, "health reporta el servicio esperado", health)
    check(checks, "OpenAPI v1 servido por la API", openapi)
    check(checks, "login con usuario semilla ficticio", login_ok)
    check(checks, "login con contraseña incorrecta -> 401", login_wrong)
    check(checks, "/auth/me devuelve la sesión", me)
    check(checks, "búsqueda de vehículo por placa legítima", vehicles_ok)
    check(checks, "placa con formato inválido -> 400", vehicles_bad_plate)
    check(checks, "conductor lee su propia ficha", driver_own)
    check(checks, "conductor no lee ficha ajena -> 403", driver_other_forbidden)
    check(checks, "descarga de reporte legítimo", report_ok)
    check(checks, "diagnóstico contra host permitido", diagnostics_allowed)
    check(checks, "importación XML válida", telemetry_ok)
    check(checks, "supervisor crea usuario con rol forzado a driver", users_create_legit)
    check(checks, "campo role en el body -> 400", users_role_rejected)
    check(checks, "admin lista usuarios", admin_list_admin)
    check(checks, "supervisor no lista usuarios -> 403", admin_list_supervisor)
    check(checks, "resumen de pagos vía FleetPay con la key del entorno", payments)
    check(checks, "redirect relativo permitido", redirect_relative)
    check(checks, "redirect externo -> 400", redirect_external)
    check(checks, "CORS permite el origen de la allowlist", cors_allowed_origin)
    check(checks, "CORS no refleja origen desconocido", cors_unknown_origin)
    check(checks, "cabeceras de seguridad presentes", security_headers)
    check(checks, "401 sin sesión devuelve JSON", unauthenticated_is_json)

    failures = 0
    print(f"{'Flujo legítimo':<58}{'Resultado':<10}Evidencia")
    print("-" * 110)
    for name, ok, evidence in checks:
        if not ok:
            failures += 1
        print(f"{name:<58}{'PASS' if ok else 'FAIL':<10}{evidence}")

    if args.json_output:
        Path(args.json_output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_output).write_text(
            json.dumps(
                [{"name": n, "ok": ok, "evidence": e} for n, ok, e in checks],
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        print(f"\nJSON written to {args.json_output}")

    print()
    if failures:
        print(f"Legit flows FAILED: {failures} of {len(checks)}")
        return 1
    print(f"Legit flows PASS: {len(checks)} of {len(checks)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
