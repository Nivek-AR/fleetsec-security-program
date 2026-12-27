#!/usr/bin/env python3
"""Run the ephemeral authenticated ZAP staging scan and emit sanitized ZAP artifacts."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_json, load_policy, make_finding, make_report  # noqa: E402


def docker(*args: str, timeout: int = 300, input_text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        input=input_text,
    )


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def make_jwt(secret: bytes) -> str:
    now = int(time.time())
    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64url(
        json.dumps(
            {
                "sub": "3",
                "username": "admin.demo",
                "role": "admin",
                "iss": "fleetsec",
                "aud": "fleetsec-api",
                "iat": now,
                "exp": now + 3600,
            },
            separators=(",", ":"),
        ).encode()
    )
    unsigned = f"{header}.{payload}"
    signature = hmac.new(secret, unsigned.encode(), hashlib.sha256).digest()
    return f"{unsigned}.{b64url(signature)}"


def http_json(url: str, headers: dict[str, str] | None = None, timeout: int = 20) -> tuple[int, object]:
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read()
            try:
                return response.status, json.loads(raw.decode("utf-8"))
            except Exception:  # noqa: BLE001
                return response.status, raw.decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001
            return exc.code, raw.decode("utf-8", "replace")


def wait_http(url: str, timeout: int = 90, headers: dict[str, str] | None = None) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            status, _ = http_json(url, headers=headers, timeout=5)
            if 200 <= status < 500:
                return True
        except Exception:  # noqa: BLE001
            pass
        time.sleep(1)
    return False


def load_operations(openapi_path: Path, policy: dict) -> tuple[list[dict], list[dict], list[str]]:
    spec = yaml.safe_load(openapi_path.read_text(encoding="utf-8"))
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        raise PipelineError("invalid OpenAPI document")
    root_security = spec.get("security") or []
    methods = ("get", "post", "put", "patch", "delete", "options", "head")
    excluded_list = policy["dast"]["excluded_operations"]
    excluded = {(item["method"].upper(), item["path"]): item for item in excluded_list}
    protected: list[dict] = []
    excluded_ops: list[dict] = []
    unclassified: list[str] = []
    seen_ops: set[tuple[str, str]] = set()
    for path, path_item in spec["paths"].items():
        if not isinstance(path_item, dict):
            continue
        for method in methods:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            key = (method.upper(), path)
            seen_ops.add(key)
            security = operation.get("security", root_security)
            is_protected = bool(security)
            if key in excluded:
                if is_protected:
                    unclassified.append(f"excluded operation is actually protected: {key[0]} {key[1]}")
                else:
                    excluded_ops.append({"method": key[0], "path": key[1], **excluded[key]})
            elif is_protected:
                protected.append({"method": key[0], "path": key[1]})
            else:
                unclassified.append(f"unclassified public operation: {key[0]} {key[1]}")
    for key in excluded:
        if key not in seen_ops:
            unclassified.append(f"policy excludes missing operation: {key[0]} {key[1]}")
    return protected, excluded_ops, unclassified


def normalize_concrete_path(concrete: str, operations: list[dict]) -> tuple[str, str] | None:
    import re

    parsed = urllib.parse.urlsplit(concrete)
    path = parsed.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    for op in operations:
        template = op["path"]
        segments = []
        for segment in template.split("/"):
            if segment.startswith("{") and segment.endswith("}"):
                segments.append("[^/]+")
            else:
                segments.append(re.escape(segment))
        pattern = "^" + "/".join(segments) + "$"
        if re.match(pattern, path):
            return op["method"], template
    return None


def zap_api_get(container: str, path: str, timeout: int = 60) -> object:
    proc = docker("exec", container, "curl", "-fsS", "--max-time", str(max(5, timeout - 5)), f"http://127.0.0.1:8080{path}", timeout=timeout)
    if proc.returncode != 0:
        raise PipelineError(f"ZAP API call failed: {path}")
    try:
        return json.loads(proc.stdout)
    except Exception as exc:  # noqa: BLE001
        raise PipelineError(f"ZAP API returned invalid JSON: {type(exc).__name__}") from exc


def _expected_4xx_operations(policy: dict) -> dict[tuple[str, str], dict]:
    dast = policy.get("dast") or {}
    raw_entries = None
    for key in ("expected_4xx_operations", "expected_4xx", "authorized_4xx_operations"):
        if isinstance(dast.get(key), list):
            raw_entries = dast[key]
            break
        if isinstance(dast.get(key), dict):
            converted = []
            for op_key, spec in dast[key].items():
                if isinstance(op_key, str) and " " in op_key.strip():
                    method, path = op_key.strip().split(" ", 1)
                    item = dict(spec) if isinstance(spec, dict) else {"statuses": spec}
                    item.setdefault("method", method)
                    item.setdefault("path", path)
                    converted.append(item)
            raw_entries = converted
            break
    result: dict[tuple[str, str], dict] = {}
    for entry in raw_entries or []:
        if not isinstance(entry, dict):
            continue
        method = str(entry.get("method") or "").upper()
        path = str(entry.get("path") or "")
        if not method or not path:
            continue
        raw_statuses = entry.get("statuses", entry.get("status_codes", entry.get("codes", entry.get("status"))))
        if isinstance(raw_statuses, int):
            statuses = [raw_statuses]
        elif isinstance(raw_statuses, list):
            statuses = [int(x) for x in raw_statuses if isinstance(x, int) or (isinstance(x, str) and x.isdigit())]
        else:
            statuses = []
        reason = str(entry.get("reason") or entry.get("justification") or "").strip()
        allowed = {code for code in statuses if 400 <= code < 500 and code not in (401, 403, 404)}
        if 403 in statuses:
            allowed.add(403)
        if not allowed or not reason:
            continue
        result[(method, path)] = {
            "statuses": allowed,
            "reason": reason,
            "reference": str(entry.get("reference") or "").strip(),
        }
    return result


def coverage_from_messages(
    messages: list[dict],
    token: str,
    protected: list[dict],
    excluded: list[dict],
    unclassified: list[str],
    policy: dict,
) -> dict:
    covered: set[tuple[str, str]] = set()
    observed_status: dict[tuple[str, str], set[int]] = {}
    counted_status: dict[tuple[str, str], set[int]] = {}
    not_counted: dict[tuple[str, str, int, str], dict] = {}
    expected_4xx = _expected_4xx_operations(policy)
    authenticated_requests = 0
    for message in messages:
        if not isinstance(message, dict):
            continue
        request_header = str(message.get("requestHeader") or "")
        response_header = str(message.get("responseHeader") or "")
        lines = request_header.splitlines()
        if not lines:
            continue
        parts = lines[0].split()
        if len(parts) < 2:
            continue
        method = parts[0].upper()
        try:
            parsed_request = urllib.parse.urlsplit(parts[1])
            concrete_path = parsed_request.path or "/"
        except Exception:  # noqa: BLE001
            concrete_path = parts[1].split("?", 1)[0] or "/"
        if len(concrete_path) > 1 and concrete_path.endswith("/"):
            concrete_path = concrete_path[:-1]
        auth_valid = False
        for header_line in lines[1:]:
            if ":" in header_line:
                name, value = header_line.split(":", 1)
                if name.strip().lower() == "authorization":
                    candidate = value.strip()
                    expected = f"Bearer {token}"
                    auth_valid = hmac.compare_digest(candidate, expected)
                    break
        if not auth_valid:
            continue
        authenticated_requests += 1
        resp_lines = response_header.splitlines()
        status_code = 0
        if resp_lines:
            status_parts = resp_lines[0].split()
            if len(status_parts) >= 2 and status_parts[1].isdigit():
                status_code = int(status_parts[1])
        matched = normalize_concrete_path(concrete_path, protected)
        reason = ""
        counts = False
        if matched:
            observed_status.setdefault(matched, set()).add(status_code)
        if 200 <= status_code < 300:
            counts = True
            if matched:
                covered.add(matched)
        elif status_code == 401:
            reason = "status_401_never_counted"
        elif status_code == 404:
            reason = "status_404_never_counted"
        elif status_code == 0:
            reason = "missing_response_status"
        elif 500 <= status_code < 600:
            reason = "status_5xx_never_counted"
        elif 400 <= status_code < 500:
            if not matched:
                reason = "unmatched_operation_4xx"
            else:
                authorization = expected_4xx.get(matched)
                if authorization and status_code in authorization["statuses"]:
                    if status_code == 403 and not auth_valid:
                        reason = "status_403_requires_valid_bearer"
                    else:
                        counts = True
                        covered.add(matched)
                else:
                    reason = "unauthorized_expected_4xx"
        else:
            reason = "status_not_2xx_or_authorized_4xx"
        if counts:
            if matched:
                counted_status.setdefault(matched, set()).add(status_code)
            continue
        key = (method, matched[1] if matched else concrete_path, status_code, reason)
        entry = not_counted.get(key)
        if entry is None:
            entry = {
                "method": method,
                "path": matched[1] if matched else urllib.parse.quote(concrete_path, safe="/{}.-_~")[:240],
                "operation": f"{matched[0]} {matched[1]}" if matched else None,
                "status": status_code,
                "reason": reason,
                "count": 0,
            }
            not_counted[key] = entry
        entry["count"] += 1
    total = len(protected)
    covered_count = len(covered)
    required = float(policy["dast"]["min_coverage"])
    return {
        "schema": "fleetsec.zap-coverage.v1",
        "protected_total": total,
        "covered_total": covered_count,
        "coverage_ratio": round(covered_count / total, 4) if total else 0.0,
        "required_ratio": required,
        "meets_threshold": total > 0 and (covered_count / total) >= required,
        "authenticated_requests_examined": authenticated_requests,
        "authenticated_requests_not_counted": sorted(
            not_counted.values(), key=lambda x: (str(x["method"]), str(x["path"]), int(x["status"]), str(x["reason"]))
        ),
        "operations": [
            {
                "method": op["method"],
                "path": op["path"],
                "covered": (op["method"], op["path"]) in covered,
                "status_codes": sorted(observed_status.get((op["method"], op["path"]), set())),
                "counted_status_codes": sorted(counted_status.get((op["method"], op["path"]), set())),
            }
            for op in protected
        ],
        "excluded_operations": [{"method": e["method"], "path": e["path"], "reason": e.get("reason", "")} for e in excluded],
        "unclassified": unclassified,
        "auth_definition": "request carried valid generated Bearer and response status was 2xx, or an explicitly authorized and justified expected 4xx from policy (never 401/404/5xx)",
    }


def coverage_from_zap(container: str, token: str, protected: list[dict], excluded: list[dict], unclassified: list[str], policy: dict) -> dict:
    messages: list[dict] = []
    start = 0
    page_size = 500
    total_messages = 0
    while start < 20000:
        data = zap_api_get(container, f"/JSON/core/view/messages/?start={start}&count={page_size}", timeout=60)
        if not isinstance(data, dict):
            raise PipelineError("ZAP API messages query failed")
        batch = data.get("messages")
        if not isinstance(batch, list) or not batch:
            break
        total_messages += len(batch)
        messages.extend(batch)
        if len(batch) < page_size:
            break
        start += page_size
    coverage = coverage_from_messages(messages, token, protected, excluded, unclassified, policy)
    coverage["total_messages_examined"] = total_messages
    return coverage

def wait_plan(api_url: str, report_path: Path, timeout: int = 360) -> None:
    # runPlan is invoked separately; poll plan progress when a plan id is returned and wait for report.
    deadline = time.time() + timeout
    while time.time() < deadline:
        if report_path.is_file() and report_path.stat().st_size > 0:
            return
        time.sleep(2)
    raise PipelineError("ZAP automation plan did not produce a report before timeout")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--config-root", default=".")
    args = parser.parse_args()

    repo = Path(args.repo_root).resolve()
    config_root = Path(args.config_root)
    if not config_root.is_absolute():
        config_root = (repo / config_root).resolve()
    security_dir = Path(args.security_dir)
    if not security_dir.is_absolute():
        security_dir = (repo / security_dir).resolve()
    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = (repo / output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    policy = load_policy(security_dir)
    run_id = uuid.uuid4().hex[:10]
    net = f"fleetsec-dast-{run_id}"
    names = {
        "dynamo": f"fleetsec-dast-{run_id}-dynamo",
        "init": f"fleetsec-dast-{run_id}-init",
        "secure": f"fleetsec-dast-{run_id}-secure",
        "zap": f"fleetsec-dast-{run_id}-zap",
        "fleetpay": f"fleetsec-dast-{run_id}-fleetpay",
        "probe": f"fleetsec-dast-{run_id}-fleetpay-probe",
    }
    tags = {
        "secure": f"fleetsec-dast-secure:{run_id}",
        "init": f"fleetsec-dast-init:{run_id}",
        "sims": f"fleetsec-dast-sims:{run_id}",
    }
    state: dict = {
        "network": net,
        "containers": [],
        "images": [],
        "coverage": None,
        "report_path": None,
        "errors": [],
    }
    findings: list[dict] = []
    blocking: list[str] = []
    errors: list[str] = []
    metadata: dict = {
        "staging": "ephemeral-runner",
        "scope_note": "does not test ALB, WAF, public TLS or AWS perimeter (block 5)",
        "auth_bearer_env": "ZAP_AUTH_HEADER_VALUE (ZAP process environment, not plan env section)",
        "fleetpay_simulator": "lab FleetSec.Sims on ephemeral network alias fleetpay-sim, no published ports, per-run generated key",
    }
    token = ""
    fleetpay_key = "dast-" + secrets.token_urlsafe(32)
    raw_report_path: Path | None = None
    try:
        images = load_json(security_dir / "container-images.json")["images"]
        openapi_path = config_root / "docs/openapi/fleetsec-openapi-v1.yaml"
        if not openapi_path.is_file():
            openapi_path = repo / "docs/openapi/fleetsec-openapi-v1.yaml"
        protected, excluded, unclassified = load_operations(openapi_path, policy)
        if unclassified:
            errors.extend(unclassified)
            raise PipelineError("OpenAPI classification failed")
        if not protected:
            raise PipelineError("no protected OpenAPI operations classified")

        build_env = dict(os.environ)
        for kind, dockerfile in (
            ("secure", "docker/Dockerfile.secure"),
            ("init", "docker/Dockerfile.dynamo-init"),
            ("sims", "docker/Dockerfile.sims"),
        ):
            proc = docker("build", "--quiet", "-f", dockerfile, "-t", tags[kind], str(repo), timeout=600)
            if proc.returncode != 0:
                raise PipelineError(f"docker build {kind} failed")
            state["images"].append(tags[kind])
        proc = docker("network", "create", "--label", f"fleetsec.dast={run_id}", net, timeout=60)
        if proc.returncode != 0:
            raise PipelineError("docker network create failed")

        sim_env = {"SIMS_URLS": "http://0.0.0.0:8081", "FLEETPAY_API_KEY": fleetpay_key}
        sim_args = [
            "run",
            "-d",
            "--name",
            names["fleetpay"],
            "--network",
            net,
            "--network-alias",
            "fleetpay-sim",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "-e",
            "SIMS_URLS",
            "-e",
            "FLEETPAY_API_KEY",
            tags["sims"],
        ]
        proc = subprocess.run(["docker", *sim_args], capture_output=True, text=True, timeout=120, env={**os.environ, **sim_env})
        if proc.returncode != 0:
            raise PipelineError("FleetPay simulator start failed")
        state["containers"].append(names["fleetpay"])
        state["containers"].append(names["probe"])
        probe_script = (
            "deadline=$((SECONDS+60)); while [ $SECONDS -lt $deadline ]; do "
            "if exec 3<>/dev/tcp/fleetpay-sim/8081 2>/dev/null; then "
            "exec 3<&-; exec 3>&-; exit 0; fi; sleep 1; done; exit 1"
        )
        probe = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--name",
                names["probe"],
                "--network",
                net,
                "--entrypoint",
                "/bin/bash",
                tags["secure"],
                "-c",
                probe_script,
            ],
            capture_output=True,
            text=True,
            timeout=90,
        )
        if probe.returncode != 0:
            raise PipelineError("FleetPay simulator did not become available")
        print(f"dast stage: FleetPay simulator ready at {int(time.time())}", flush=True)

        proc = docker(
            "run",
            "-d",
            "--name",
            names["dynamo"],
            "--network",
            net,
            "--network-alias",
            "dynamo",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            images["dynamodb-local"],
            "-jar",
            "DynamoDBLocal.jar",
            "-inMemory",
            "-sharedDb",
            timeout=120,
        )
        if proc.returncode != 0:
            raise PipelineError("DynamoDB Local start failed")
        state["containers"].append(names["dynamo"])

        health_cmd = [
            "curl",
            "-fsS",
            "-X",
            "POST",
            "http://127.0.0.1:8000/",
            "-H",
            "Content-Type: application/x-amz-json-1.0",
            "-H",
            "X-Amz-Target: DynamoDB_20120810.ListTables",
            "-H",
            "Authorization: AWS4-HMAC-SHA256 Credential=local/20261226/us-east-1/dynamodb/aws4_request, SignedHeaders=host;x-amz-date;x-amz-target, Signature=0000",
            "-d",
            "{}",
        ]
        dynamo_ready = False
        for _ in range(60):
            check = subprocess.run(["docker", "exec", names["dynamo"], *health_cmd], capture_output=True, timeout=15)
            if check.returncode == 0:
                dynamo_ready = True
                break
            time.sleep(1)
        if not dynamo_ready:
            raise PipelineError("DynamoDB Local did not become ready")

        proc = docker(
            "run",
            "--rm",
            "--name",
            names["init"],
            "--network",
            net,
            "-e",
            "DYNAMODB_SERVICE_URL=http://dynamo:8000",
            "-e",
            "DYNAMODB_TABLE=fleetsec-rate-limits",
            "-e",
            "DYNAMODB_TTL_ATTRIBUTE=ttl",
            "-e",
            "AWS_REGION=us-east-1",
            tags["init"],
            timeout=120,
        )
        if proc.returncode != 0:
            raise PipelineError("DynamoDB initializer failed")

        jwt_material = secrets.token_bytes(48)
        jwt_key = base64.b64encode(jwt_material).decode()
        hmac_key = base64.b64encode(secrets.token_bytes(48)).decode()
        test_username = f"zap.probe.{uuid.uuid4().hex[:8]}"
        test_password = "Zap!" + secrets.token_urlsafe(18)
        token = make_jwt(jwt_material)
        secure_port = free_port()
        secure_env = {
            "ASPNETCORE_URLS": "http://0.0.0.0:8080",
            "JWT_SIGNING_KEY": jwt_key,
            "AUTH_ACCOUNT_HMAC_KEY": hmac_key,
            "FLEETPAY_API_KEY": fleetpay_key,
            "FLEETPAY_URL": "http://fleetpay-sim:8081",
            "DIAG_ALLOWED_HOSTS": "secure",
            "CORS_ALLOWED_ORIGINS": "https://app.fleetsec.example.test",
            "RATE_LIMIT_STORE": "dynamodb",
            "DYNAMODB_SERVICE_URL": "http://dynamo:8000",
            "DYNAMODB_TABLE": "fleetsec-rate-limits",
            "AUTH_IP_LIMIT": "1000000",
            "AUTH_IP_WINDOW_SECONDS": "60",
            "AUTH_IP_ACCOUNT_LIMIT": "1000000",
            "AUTH_IP_ACCOUNT_WINDOW_SECONDS": "60",
            "AUTH_ACCOUNT_LIMIT": "1000000",
            "AUTH_ACCOUNT_WINDOW_SECONDS": "60",
            "AUTH_GLOBAL_LIMIT": "1000000",
            "AUTH_GLOBAL_WINDOW_SECONDS": "60",
            "AUTH_BLOCK_INITIAL_SECONDS": "1",
            "AUTH_BLOCK_MAX_SECONDS": "1",
            "AUTH_DYNAMO_TIMEOUT_MS": "3000",
            "AUTH_DYNAMO_MAX_RETRIES": "0",
        }
        run_args = [
            "run",
            "-d",
            "--name",
            names["secure"],
            "--network",
            net,
            "--network-alias",
            "secure",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "-p",
            f"127.0.0.1:{secure_port}:8080",
        ]
        for key in secure_env:
            run_args.extend(["-e", key])
        run_args.append(tags["secure"])
        proc = subprocess.run(["docker", *run_args], capture_output=True, text=True, timeout=120, env={**os.environ, **secure_env})
        if proc.returncode != 0:
            raise PipelineError("Secure staging container start failed")
        state["containers"].append(names["secure"])

        if not wait_http(f"http://127.0.0.1:{secure_port}/api/v1/health/ready", timeout=90):
            raise PipelineError("Secure staging readiness endpoint did not become ready")
        status, me_body = http_json(
            f"http://127.0.0.1:{secure_port}/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
            timeout=15,
        )
        if status != 200 or not isinstance(me_body, dict) or me_body.get("role") != "admin":
            raise PipelineError("generated JWT verification against protected /api/v1/auth/me failed")
        metadata["jwt_verified_against"] = "GET /api/v1/auth/me"
        metadata["jwt_verified"] = True
        fleetpay_status, fleetpay_body = http_json(
            f"http://127.0.0.1:{secure_port}/api/v1/fleet/payments",
            headers={"Authorization": f"Bearer {token}"},
            timeout=15,
        )
        upstream = fleetpay_body.get("upstream") if isinstance(fleetpay_body, dict) else None
        if (
            fleetpay_status != 200
            or not isinstance(fleetpay_body, dict)
            or int(fleetpay_body.get("upstream_status") or 0) != 200
            or not isinstance(upstream, dict)
            or upstream.get("source") != "fleetpay-sim"
            or "payout_total_cop" not in upstream
        ):
            raise PipelineError("FleetPay simulator verification through /api/v1/fleet/payments failed")
        metadata["fleetpay_verified_against"] = "GET /api/v1/fleet/payments"
        metadata["fleetpay_verified"] = True
        metadata["fleetpay_alias"] = "fleetpay-sim"
        metadata["fleetpay_published_ports"] = []

        workdir = Path(tempfile.mkdtemp(prefix="fleetsec-dast-wrk-"))
        try:
            workdir.chmod(0o777)
        except OSError:
            pass
        state["workdir"] = str(workdir)
        print(f"dast stage: staging ready at {int(time.time())}", flush=True)
        zap_env = {
            "ZAP_AUTH_HEADER_VALUE": f"Bearer {token}",
            "ZAP_AUTH_HEADER": "Authorization",
            "ZAP_TARGET": "http://secure:8080",
            "ZAP_TEST_USERNAME": test_username,
            "ZAP_TEST_PASSWORD": test_password,
        }
        proc = subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                names["zap"],
                "--network",
                net,
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "-v",
                f"{(config_root / '.github/ci').as_posix()}:/zap/ci:ro",
                "-v",
                f"{(config_root / 'docs/openapi').as_posix()}:/zap/openapi:ro",
                "-v",
                f"{workdir.as_posix()}:/zap/wrk:rw",
                "-e",
                "ZAP_AUTH_HEADER_VALUE",
                "-e",
                "ZAP_AUTH_HEADER",
                "-e",
                "ZAP_TARGET",
                "-e",
                "ZAP_TEST_USERNAME",
                "-e",
                "ZAP_TEST_PASSWORD",
                images["zap"],
                "/zap/zap.sh",
                "-daemon",
                "-silent",
                "-notel",
                "-host",
                "0.0.0.0",
                "-port",
                "8080",
                "-config",
                "api.disablekey=true",
                "-config",
                "api.addrs.addr.name=.*",
                "-config",
                "api.addrs.addr.regex=true",
            ],
            capture_output=True,
            text=True,
            timeout=180,
            env={**os.environ, **zap_env},
        )
        if proc.returncode != 0:
            raise PipelineError("ZAP daemon start failed")
        state["containers"].append(names["zap"])
        zap_ready = False
        deadline = time.time() + 120
        while time.time() < deadline:
            probe = docker("exec", names["zap"], "curl", "-fsS", "--max-time", "5", "http://127.0.0.1:8080/JSON/core/view/version/", timeout=15)
            if probe.returncode == 0:
                zap_ready = True
                break
            time.sleep(2)
        if not zap_ready:
            logs = docker("logs", "--tail", "120", names["zap"], timeout=30)
            detail = (logs.stdout or "") + (logs.stderr or "")
            for line in detail.splitlines()[-120:]:
                print("zap-log:", __import__("common").sanitize_text(line, 400), flush=True)
            raise PipelineError("ZAP API did not become ready")
        print(f"dast stage: ZAP daemon ready at {int(time.time())}", flush=True)

        raw_report_path = workdir / "zap-report.json"
        plan_proc = docker(
            "exec",
            names["zap"],
            "curl",
            "-fsS",
            "--max-time",
            "300",
            "http://127.0.0.1:8080/JSON/automation/action/runPlan/?filePath=/zap/ci/zap-plan.yaml",
            timeout=320,
        )
        if plan_proc.returncode != 0:
            logs = docker("logs", "--tail", "120", names["zap"], timeout=30)
            detail = (plan_proc.stdout or "") + (plan_proc.stderr or "") + (logs.stdout or "") + (logs.stderr or "")
            for line in detail.splitlines()[-120:]:
                print("zap-log:", __import__("common").sanitize_text(line, 400), flush=True)
            raise PipelineError("ZAP runPlan failed")
        plan_response = None
        try:
            plan_response = json.loads(plan_proc.stdout) if plan_proc.stdout.strip() else None
        except Exception:  # noqa: BLE001
            plan_response = None
        deadline = time.time() + 380
        while time.time() < deadline:
            if raw_report_path.is_file() and raw_report_path.stat().st_size > 0:
                break
            time.sleep(2)
        if not raw_report_path.is_file():
            logs = docker("logs", "--tail", "120", names["zap"], timeout=30)
            detail = (logs.stdout or "") + (logs.stderr or "")
            for line in detail.splitlines()[-120:]:
                print("zap-log:", __import__("common").sanitize_text(line, 400), flush=True)
            raise PipelineError("ZAP automation plan did not produce report")
        state["report_path"] = str(raw_report_path)

        coverage = coverage_from_zap(names["zap"], token, protected, excluded, unclassified, policy)
        state["coverage"] = coverage
        atomic_write_json(output_dir / "coverage.json", coverage)

        raw_report = load_json(raw_report_path, max_bytes=50 * 1024 * 1024)
        report, findings, blocking = parse_zap_report(raw_report, policy, args.commit, coverage)
        metadata.update(report.get("metadata", {}))
        metadata["coverage"] = {
            "protected_total": coverage["protected_total"],
            "covered_total": coverage["covered_total"],
            "coverage_ratio": coverage["coverage_ratio"],
            "required_ratio": coverage["required_ratio"],
            "meets_threshold": coverage["meets_threshold"],
            "operations": coverage.get("operations", []),
        }
        if not coverage["meets_threshold"]:
            errors.append("ZAP authenticated coverage below required threshold")
        report["errors"] = errors + report.get("errors", [])
        report["complete"] = not report["errors"]
        report["metadata"] = metadata
        report["generated_at"] = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        report["findings"] = findings
        report["blocking"] = sorted(set(blocking))
        atomic_write_json(output_dir / "report.json", report)
        print(
            f"dast-zap findings={len(findings)} blocking={len(blocking)} "
            f"coverage={coverage['covered_total']}/{coverage['protected_total']} complete={report['complete']}"
        )
        return 1 if blocking or errors or not report["complete"] else 0
    except Exception as exc:  # noqa: BLE001
        errors.append(f"DAST staging/ZAP failed: {type(exc).__name__}: {str(exc)[:250]}")
        report = make_report(
            tool="zap",
            tool_version="ZAP-2.17.1",
            commit=args.commit,
            findings=findings,
            blocking=blocking,
            complete=False,
            errors=errors,
            metadata=metadata,
        )
        atomic_write_json(output_dir / "report.json", report)
        print(f"dast-zap failed: {type(exc).__name__}")
        return 1
    finally:
        for container in reversed(state.get("containers", [])):
            docker("rm", "-f", container, timeout=60)
        if state.get("network"):
            docker("network", "rm", state["network"], timeout=60)
        for image in state.get("images", []):
            docker("image", "rm", "-f", image, timeout=120)
        workdir_path = state.get("workdir")
        if workdir_path:
            shutil.rmtree(workdir_path, ignore_errors=True)


def parse_zap_report(raw: dict, policy: dict, commit: str, coverage: dict) -> tuple[dict, list[dict], list[str]]:
    dast = policy["dast"]
    severity_map = {str(k): str(v).upper() for k, v in dast["severity_map"].items()}
    blocking_severities = {str(s).upper() for s in dast["blocking_severities"]}
    findings: list[dict] = []
    blocking: list[str] = []
    sites = raw.get("site") if isinstance(raw, dict) else None
    if not isinstance(sites, list):
        raise PipelineError("ZAP JSON report missing site list")
    seen: set[str] = set()
    for site in sites:
        if not isinstance(site, dict):
            continue
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict):
                continue
            plugin = str(alert.get("pluginid") or "unknown")
            riskcode = str(alert.get("riskcode") if alert.get("riskcode") is not None else "")
            severity = severity_map.get(riskcode, "INFORMATIONAL")
            alert_name = str(alert.get("alert") or alert.get("name") or plugin)
            instances = alert.get("instances") or []
            if not isinstance(instances, list) or not instances:
                instances = [{}]
            for instance in instances:
                if not isinstance(instance, dict):
                    continue
                uri = str(instance.get("uri") or "")
                method = str(instance.get("method") or "GET").upper()
                parsed = urllib.parse.urlsplit(uri)
                path = parsed.path or "/"
                if len(path) > 1 and path.endswith("/"):
                    path = path[:-1]
                finding_id = f"zap:{plugin}:{method}:{path}"
                if finding_id in seen:
                    continue
                seen.add(finding_id)
                finding = make_finding(
                    scanner="zap",
                    rule=f"{plugin}:{alert_name}",
                    severity=severity,
                    path=f"{method} {path}",
                    message=f"{alert_name} ({severity})",
                    metadata={"pluginid": plugin, "riskcode": riskcode, "url_path": path},
                )
                finding["id"] = finding_id
                findings.append(finding)
                if severity in blocking_severities:
                    blocking.append(finding_id)
    report = make_report(
        tool="zap",
        tool_version="ZAP-2.17.1",
        commit=commit,
        findings=findings,
        blocking=blocking,
        complete=True,
        errors=[],
        metadata={
            "severity_mapping": {
                "3": "HIGH (blocks)",
                "2": "MEDIUM (publishes/updates security/medium issue)",
                "1": "LOW",
                "0": "INFORMATIONAL",
            },
            "coverage": {
                "protected_total": coverage["protected_total"],
                "covered_total": coverage["covered_total"],
                "coverage_ratio": coverage["coverage_ratio"],
                "required_ratio": coverage["required_ratio"],
                "meets_threshold": coverage["meets_threshold"],
                "operations": coverage.get("operations", []),
            },
        },
    )
    return report, findings, blocking


if __name__ == "__main__":
    raise SystemExit(main())
