"""Shared helpers for the FleetSec lab PoC suite. Python 3 standard library only."""

from __future__ import annotations

import base64
import http.client as http_client
import json
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

SEED_PASSWORD = "FleetSec!Demo2026"
SEED_USERS = {
    "driver": "conductor.demo",
    "supervisor": "supervisor.demo",
    "admin": "admin.demo",
    "lockout": "probe.lockout",
}

SYNTHETIC_KEY_PATTERN = r"fpk_live_[0-9a-f]{32}"
SENSITIVE_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)


@dataclass
class Response:
    status: int
    headers: dict
    body: str

    def json(self):
        try:
            return json.loads(self.body)
        except (ValueError, TypeError):
            return None


def http(method, url, *, headers=None, body=None, timeout=15):
    """Raw HTTP call that never follows redirects (V-13 needs to read the 302)."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme in {url}")
    connection_cls = http_client.HTTPSConnection if parsed.scheme == "https" else http_client.HTTPConnection
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn = connection_cls(parsed.hostname, port, timeout=timeout)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    payload = body.encode("utf-8") if isinstance(body, str) else body
    try:
        conn.request(method, path, body=payload, headers=dict(headers or {}))
        raw = conn.getresponse()
        text = raw.read().decode("utf-8", "replace")
        return Response(raw.status, {k.lower(): v for k, v in raw.getheaders()}, text)
    finally:
        conn.close()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def count_log_events(logs: str, marker: str) -> int:
    """Count structured JSON log events whose Message string contains the marker.

    Every non-empty line is one JSON event. Only the top-level Message string counts, so
    the same marker repeated in State (for example State.{OriginalFormat}) counts once per
    line. A line containing the marker that is not valid JSON raises ValueError.
    """
    count = 0
    for line_number, raw_line in enumerate(logs.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            if marker in line:
                raise ValueError(
                    f"invalid JSON log line {line_number} ({type(exc).__name__}) "
                    f"containing marker {marker!r}"
                ) from exc
            continue
        if not isinstance(event, dict):
            continue
        message = event.get("Message")
        if isinstance(message, str) and marker in message:
            count += 1
    return count


def unique_suffix() -> str:
    return uuid.uuid4().hex[:8]


@dataclass
class Ctx:
    base_url: str
    repo_root: Path
    variant: str = "unknown"
    canary_file: str = "/app/Fixtures/canary.txt"
    metadata_url: str = (
        "http://metadata-sim:8082/latest/meta-data/iam/security-credentials/fleetsec-lab-role"
    )
    diag_url: str = "http://diag-sim:8080/status"
    fleetpay_url: str = "http://127.0.0.1:18081"
    logs_file: Path | None = None
    project_dir: Path | None = None
    _tokens: dict = field(default_factory=dict)

    def url(self, path: str) -> str:
        return self.base_url.rstrip("/") + path

    def login(self, username: str, password: str = SEED_PASSWORD):
        resp = http(
            "POST",
            self.url("/api/v1/auth/login"),
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": username, "password": password}),
        )
        if resp.status == 200:
            return (resp.json() or {}).get("access_token")
        return None

    def token(self, role_key: str):
        username = SEED_USERS[role_key]
        if username not in self._tokens:
            self._tokens[username] = self.login(username)
        return self._tokens[username]

    def auth(self, role_key: str) -> dict:
        token = self.token(role_key)
        return {"Authorization": f"Bearer {token}"} if token else {}

def ensure_dynamo_table(
    table_name: str,
    *,
    network: str = "fleetsec-secure-zone",
    service_url: str = "http://dynamodb-local:8000",
    image: str = "fleetsec-lab-dynamodb-init",
    timeout: int = 90,
) -> str:
    """Run the idempotent initializer container and fail loudly if it does not succeed."""
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "--network", network,
            "-e", f"DYNAMODB_SERVICE_URL={service_url}",
            "-e", f"DYNAMODB_TABLE={table_name}",
            image,
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    output = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        raise RuntimeError(
            f"DynamoDB initializer failed for table {table_name} (exit {proc.returncode}): {output.strip()[:400]}"
        )
    return output.strip()

