"""Shared helpers for the FleetSec DevSecOps pipeline (Python standard library only)."""

from __future__ import annotations

import email.utils
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path
from typing import Any

REPORT_SCHEMA = "fleetsec.scan-report.v1"
SUPPRESSIONS_SCHEMA = "fleetsec.suppressions.v1"
MAX_REPORT_BYTES = 5 * 1024 * 1024
MAX_ARTIFACT_BYTES = 50 * 1024 * 1024
DEFAULT_REQUEST_RETRIES = 3  # total attempts inside _request_raw (initial + 2 retries)
ARTIFACT_DOWNLOAD_HTTP_REQUESTS = 2  # API request + redirected storage download

SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._:/@\[\]{}+\-]")
MAX_FINDING_ID_LEN = 240
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
BEARER_RE = re.compile(r"(?i)bearer\s+\S+")
AWS_KEY_RE = re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")
SYNTHETIC_KEY_RE = re.compile(r"fpk_live_[0-9a-f]{32}")
LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{40,}")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class PipelineError(RuntimeError):
    pass


class RateLimitError(PipelineError):
    """GitHub API rate limit (403/429) that cannot be waited out within budget."""


class TransportError(PipelineError):
    """GitHub API transport failure after the allowed HTTP attempts."""


class GitHubApiError(PipelineError):
    """GitHub API returned an unexpected status, invalid JSON or malformed payload."""


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utcnow().replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso(value: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise PipelineError("timestamp must be an ISO-8601 UTC string ending in Z")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def normalize_path(value: str) -> str:
    path = str(value or "").replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    path = path.lstrip("/")
    return path


def normalize_operation(method: str, path: str) -> str:
    return f"{method.upper()} {path}"


def sanitize_id(value: str) -> str:
    cleaned = SAFE_ID_RE.sub("-", str(value))
    return cleaned[:240]


def sanitize_text(value: Any, max_len: int = 500) -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ")
    text = CONTROL_RE.sub(" ", text)
    text = JWT_RE.sub("[REDACTED_JWT]", text)
    text = BEARER_RE.sub("Bearer [REDACTED]", text)
    text = AWS_KEY_RE.sub("[REDACTED_AWS_KEY]", text)
    text = SYNTHETIC_KEY_RE.sub("[REDACTED_SYNTHETIC_KEY]", text)
    text = LONG_TOKEN_RE.sub("[REDACTED_TOKEN]", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text


def sanitize_markdown(value: Any, max_len: int = 3000) -> str:
    text = str(value or "").replace("\r", " ").replace("\x00", "")
    text = JWT_RE.sub("[REDACTED_JWT]", text)
    text = BEARER_RE.sub("Bearer [REDACTED]", text)
    text = AWS_KEY_RE.sub("[REDACTED_AWS_KEY]", text)
    text = SYNTHETIC_KEY_RE.sub("[REDACTED_SYNTHETIC_KEY]", text)
    text = LONG_TOKEN_RE.sub("[REDACTED_TOKEN]", text)
    text = text.strip()
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text


def bound_id(raw: str) -> str:
    raw = str(raw)
    cleaned = SAFE_ID_RE.sub("-", raw)
    if cleaned == raw and len(cleaned) <= MAX_FINDING_ID_LEN:
        return cleaned
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    suffix = "-" + digest
    return cleaned[: MAX_FINDING_ID_LEN - len(suffix)] + suffix


def finding_id(scanner: str, rule: str, path: str, discriminator: str = "") -> str:
    parts = [scanner, rule, normalize_path(path)]
    if discriminator:
        parts.append(discriminator)
    return bound_id(":".join(parts))


def trivy_package_discriminator(vuln: dict) -> str:
    if not isinstance(vuln, dict):
        vuln = {}
    pkg_name = str(vuln.get("PkgName") or "")
    installed = str(vuln.get("InstalledVersion") or "")
    raw_pkg_path = vuln.get("PkgPath")
    pkg_path = raw_pkg_path if isinstance(raw_pkg_path, str) else ""
    discriminator = f"{pkg_name}:{installed}"
    if pkg_path.strip():
        discriminator += f":{normalize_path(pkg_path)}"
    digest = hashlib.sha256("\x1f".join([pkg_name, installed, pkg_path]).encode("utf-8")).hexdigest()[:8]
    return f"{discriminator}:{digest}"


def make_finding(
    *,
    scanner: str,
    rule: str,
    severity: str,
    path: str,
    message: str,
    line: int | None = None,
    metadata: dict[str, Any] | None = None,
    discriminator: str = "",
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": finding_id(scanner, rule, path, discriminator),
        "scanner": scanner,
        "rule": sanitize_text(rule, 200),
        "severity": str(severity).upper(),
        "path": normalize_path(path),
        "message": sanitize_text(message, 500),
    }
    if line is not None:
        item["line"] = int(line)
    if metadata:
        item["metadata"] = metadata
    return item


def make_report(
    *,
    tool: str,
    tool_version: str,
    commit: str,
    findings: list[dict[str, Any]],
    blocking: list[str],
    complete: bool = True,
    errors: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema": REPORT_SCHEMA,
        "tool": tool,
        "tool_version": sanitize_text(tool_version, 80),
        "commit": commit,
        "generated_at": iso_now(),
        "complete": bool(complete),
        "errors": [sanitize_text(e, 400) for e in (errors or [])],
        "findings": findings,
        "blocking": sorted(set(blocking)),
        "metadata": metadata or {},
    }


def load_json(path: Path, max_bytes: int = MAX_REPORT_BYTES) -> Any:
    if not path.is_file():
        raise PipelineError(f"missing JSON file: {path}")
    if path.stat().st_size > max_bytes:
        raise PipelineError(f"JSON file exceeds size limit: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise PipelineError(f"invalid JSON in {path}: {type(exc).__name__}") from exc


def atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def load_policy(security_dir: Path) -> dict[str, Any]:
    policy = load_json(security_dir / "policy.json")
    if not isinstance(policy, dict) or policy.get("schema") != "fleetsec.security-policy.v1":
        raise PipelineError("invalid security policy schema")
    return policy


def load_suppressions(security_dir: Path) -> list[dict[str, Any]]:
    data = load_json(security_dir / "suppressions.json")
    if not isinstance(data, dict) or data.get("schema") != SUPPRESSIONS_SCHEMA or not isinstance(data.get("entries"), list):
        raise PipelineError("invalid suppressions schema")
    required = ("scanner", "rule", "path", "reason", "date", "owner", "reference")
    entries = data["entries"]
    for entry in entries:
        if not isinstance(entry, dict):
            raise PipelineError("suppression entry must be an object")
        for field in required:
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise PipelineError(f"suppression entry missing {field}")
    return entries


def validate_report(report: Any, expected_tool: str, commit: str | None = None, max_findings: int = 2000) -> dict[str, Any]:
    if not isinstance(report, dict) or report.get("schema") != REPORT_SCHEMA:
        raise PipelineError("report schema mismatch")
    if report.get("tool") != expected_tool:
        raise PipelineError(f"report tool mismatch: expected {expected_tool}")
    if commit is not None and report.get("commit") != commit:
        raise PipelineError("report commit does not match target commit")
    if not isinstance(report.get("complete"), bool):
        raise PipelineError("report complete must be boolean")
    if not isinstance(report.get("findings"), list) or len(report["findings"]) > max_findings:
        raise PipelineError("report findings out of bounds")
    if not isinstance(report.get("errors"), list):
        raise PipelineError("report errors must be a list")
    if not isinstance(report.get("blocking"), list):
        raise PipelineError("report blocking must be a list")
    return report


def extract_report_from_zip(zip_bytes: bytes, filename: str = "report.json") -> dict[str, Any]:
    if len(zip_bytes) > MAX_ARTIFACT_BYTES:
        raise PipelineError("artifact exceeds size limit")
    try:
        with zipfile.ZipFile(io_bytes(zip_bytes)) as archive:
            names = archive.namelist()
            if filename not in names:
                raise PipelineError(f"artifact missing {filename}")
            info = archive.getinfo(filename)
            if info.file_size > MAX_REPORT_BYTES:
                raise PipelineError("report file exceeds size limit")
            raw = archive.read(filename)
    except PipelineError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise PipelineError(f"invalid artifact zip: {type(exc).__name__}") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise PipelineError(f"invalid report JSON: {type(exc).__name__}") from exc
    return data


def io_bytes(data: bytes):
    import io

    return io.BytesIO(data)


def find_common_root(paths: list[str]) -> str:
    if not paths:
        return ""
    parts = [p.split("/") for p in paths]
    prefix: list[str] = []
    for group in zip(*parts):
        if len(set(group)) == 1:
            prefix.append(group[0])
        else:
            break
    return "/".join(prefix)


CVSS_BASE_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
CVSS_WEIGHTS = {
    "AV": {"N": (85, 100), "A": (62, 100), "L": (55, 100), "P": (20, 100)},
    "AC": {"L": (77, 100), "H": (44, 100)},
    "UI": {"N": (85, 100), "R": (62, 100)},
    "CIA": {"H": (56, 100), "L": (22, 100), "N": (0, 1)},
    "PR_U": {"N": (85, 100), "L": (62, 100), "H": (27, 100)},
    "PR_C": {"N": (85, 100), "L": (68, 100), "H": (50, 100)},
}


def _fraction_pair(pair: tuple[int, int]) -> Fraction:
    return Fraction(pair[0], pair[1])


def _round_nearest_int(value) -> int:
    """Round a non-negative Fraction to the nearest integer (ties upward)."""
    quotient, remainder = divmod(value.numerator, value.denominator)
    if remainder * 2 >= value.denominator:
        quotient += 1
    return quotient


def _roundup_tenths(value: Fraction) -> int:
    """FIRST CVSS v3.1 Roundup using integer arithmetic; returns score*10."""
    scaled = value * 100000
    int_input = _round_nearest_int(scaled)
    if int_input % 10000 == 0:
        return int_input // 10000
    return int_input // 10000 + 1


def _round_nearest_tenths_legacy(value: Fraction) -> int:
    """CVSS v3.0 rounding behavior preserved: nearest tenth, ties to even."""
    scaled = value * 10
    quotient, remainder = divmod(scaled.numerator, scaled.denominator)
    if remainder * 2 > scaled.denominator or (remainder * 2 == scaled.denominator and quotient % 2 == 1):
        quotient += 1
    return quotient


def parse_cvss_v3_vector(vector: str) -> float | None:
    """Return CVSS v3.x base score for a vector, or None if malformed/missing metrics."""
    if not isinstance(vector, str):
        return None
    parts = vector.split("/")
    if len(parts) < 2 or parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    version = parts[0]
    values: dict[str, str] = {}
    for metric in parts[1:]:
        if not metric or ":" not in metric:
            return None
        key, value = metric.split(":", 1)
        if not key or not value or key in values:
            return None
        values[key] = value
    if set(values) != set(CVSS_BASE_METRICS):
        return None
    try:
        av = _fraction_pair(CVSS_WEIGHTS["AV"][values["AV"]])
        ac = _fraction_pair(CVSS_WEIGHTS["AC"][values["AC"]])
        ui = _fraction_pair(CVSS_WEIGHTS["UI"][values["UI"]])
        scope = values["S"]
        if scope not in ("U", "C"):
            return None
        pr = _fraction_pair(CVSS_WEIGHTS["PR_U" if scope == "U" else "PR_C"][values["PR"]])
        c = _fraction_pair(CVSS_WEIGHTS["CIA"][values["C"]])
        i = _fraction_pair(CVSS_WEIGHTS["CIA"][values["I"]])
        a = _fraction_pair(CVSS_WEIGHTS["CIA"][values["A"]])
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "U":
        impact = Fraction(642, 100) * iss
    else:
        impact = Fraction(752, 100) * (iss - Fraction(29, 1000)) - Fraction(325, 100) * (iss - Fraction(2, 100)) ** 15
    exploitability = Fraction(822, 100) * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    raw = impact + exploitability
    if scope == "C":
        raw = raw * Fraction(108, 100)
    score = min(raw, Fraction(10, 1))
    if version == "CVSS:3.1":
        tenths = _roundup_tenths(score)
    else:
        tenths = _round_nearest_tenths_legacy(score)
    return tenths / 10.0


def max_cvss_v3(vulnerability: dict[str, Any]) -> tuple[float | None, list[str]]:
    cvss = vulnerability.get("CVSS")
    scores: list[tuple[float, str]] = []
    if isinstance(cvss, dict):
        for source, data in cvss.items():
            if not isinstance(data, dict):
                continue
            raw_score = data.get("V3Score")
            score: float | None = None
            if raw_score is not None:
                try:
                    parsed = float(raw_score)
                    if 0.0 <= parsed <= 10.0:
                        score = parsed
                except (TypeError, ValueError):
                    score = None
            if score is None:
                vector = data.get("V3Vector")
                if isinstance(vector, str):
                    score = parse_cvss_v3_vector(vector)
            if score is not None:
                scores.append((score, str(source)))
    if not scores:
        return None, []
    max_score = max(s[0] for s in scores)
    sources = sorted({s[1] for s in scores if s[0] == max_score})
    return max_score, sources


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _is_rate_limit_response(status: int, headers: dict[str, str]) -> bool:
    if status == 429:
        return True
    if status == 403:
        if headers.get("retry-after"):
            return True
        if headers.get("x-ratelimit-remaining") == "0":
            return True
    return False


def _rate_limit_wait_seconds(headers: dict[str, str]) -> float | None:
    retry_after = headers.get("retry-after")
    if retry_after:
        try:
            return max(0.0, float(retry_after))
        except (TypeError, ValueError):
            try:
                moment = email.utils.parsedate_to_datetime(retry_after)
                if moment.tzinfo is None:
                    moment = moment.replace(tzinfo=timezone.utc)
                return max(0.0, moment.timestamp() - time.time())
            except (TypeError, ValueError, OverflowError):
                return None
    reset = headers.get("x-ratelimit-reset")
    if reset:
        try:
            return max(0.0, float(reset) - time.time())
        except (TypeError, ValueError):
            return None
    return None


class GitHubClient:
    def __init__(
        self,
        token: str | None = None,
        repo: str | None = None,
        max_rate_limit_wait_seconds: float | None = None,
    ):
        self.token = token if token is not None else os.environ.get("GITHUB_TOKEN", "")
        self.repo = repo or os.environ.get("GITHUB_REPOSITORY", "")
        if not self.repo or "/" not in self.repo:
            raise PipelineError("GITHUB_REPOSITORY is missing or invalid")
        self.owner, self.name = self.repo.split("/", 1)
        self.api_base = "https://api.github.com"
        if max_rate_limit_wait_seconds is None:
            raw_wait = os.environ.get("GITHUB_RATE_LIMIT_MAX_WAIT_SECONDS", "60")
            try:
                max_rate_limit_wait_seconds = max(0.0, float(raw_wait))
            except (TypeError, ValueError):
                max_rate_limit_wait_seconds = 60.0
        self.max_rate_limit_wait_seconds = max(0.0, float(max_rate_limit_wait_seconds))

    def _request_raw(
        self,
        method: str,
        url: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: int = 30,
        retries: int = DEFAULT_REQUEST_RETRIES,
    ) -> tuple[int, dict[str, str], bytes]:
        if not url.startswith("https://"):
            raise PipelineError("refusing non-HTTPS GitHub API URL")
        request_headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "fleetsec-security-pipeline",
        }
        if self.token:
            request_headers["Authorization"] = f"Bearer {self.token}"
        request_headers.update(headers or {})
        last_error: Exception | None = None
        rate_limit_retried = False
        for attempt in range(retries):
            req = urllib.request.Request(url, data=body, headers=request_headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=timeout) as response:
                    data = response.read()
                    resp_headers = {k.lower(): v for k, v in response.headers.items()}
                    return response.status, resp_headers, data
            except urllib.error.HTTPError as exc:
                response_headers = {k.lower(): v for k, v in exc.headers.items()}
                if _is_rate_limit_response(exc.code, response_headers):
                    if rate_limit_retried:
                        raise RateLimitError(
                            f"GitHub API rate limit persisted (HTTP {exc.code})"
                        ) from exc
                    wait = _rate_limit_wait_seconds(response_headers)
                    if wait is None:
                        raise RateLimitError(
                            f"GitHub API rate limited (HTTP {exc.code}) without usable reset header"
                        ) from exc
                    if wait > self.max_rate_limit_wait_seconds:
                        raise RateLimitError(
                            f"GitHub API rate limited (HTTP {exc.code}); wait {wait:.1f}s exceeds budget {self.max_rate_limit_wait_seconds:.1f}s"
                        ) from exc
                    rate_limit_retried = True
                    time.sleep(wait)
                    last_error = exc
                    continue
                data = exc.read()
                if exc.code in (500, 502, 503, 504) and attempt < retries - 1:
                    time.sleep(2 ** attempt)
                    last_error = exc
                    continue
                return exc.code, response_headers, data
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
                last_error = exc
                if attempt < retries - 1:
                    time.sleep(2 ** attempt)
                    continue
        raise TransportError(f"GitHub API request failed: {type(last_error).__name__}")

    def request(self, method: str, path: str, payload: Any | None = None, expected: tuple[int, ...] = (200,)) -> Any:
        url = self.api_base + path
        body = None
        headers: dict[str, str] = {}
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        status, _, data = self._request_raw(method, url, body=body, headers=headers)
        if status not in expected:
            raise GitHubApiError(f"GitHub API {method} {path} returned HTTP {status}")
        if not data:
            return None
        try:
            return json.loads(data.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise GitHubApiError(f"GitHub API returned invalid JSON: {type(exc).__name__}") from exc

    def paginate(self, path: str, max_pages: int = 20) -> list[Any]:
        results: list[Any] = []
        separator = "&" if "?" in path else "?"
        for page in range(1, max_pages + 1):
            batch = self.request("GET", f"{path}{separator}per_page=100&page={page}")
            if not isinstance(batch, list):
                raise GitHubApiError("GitHub paginated response is not a list")
            results.extend(batch)
            if len(batch) < 100:
                break
        return results

    def paginate_strict(self, path: str, max_pages: int) -> list[Any]:
        results: list[Any] = []
        separator = "&" if "?" in path else "?"
        for page in range(1, max_pages + 1):
            batch = self.request("GET", f"{path}{separator}per_page=100&page={page}")
            if not isinstance(batch, list):
                raise GitHubApiError("GitHub paginated response is not a list")
            results.extend(batch)
            if len(batch) < 100:
                return results
        raise GitHubApiError(f"GitHub paginated response exceeded {max_pages} pages")

    def get_file_bytes(self, path: str, ref: str, max_bytes: int = 1024 * 1024) -> bytes | None:
        quoted_path = urllib.parse.quote(path, safe="/")
        quoted_ref = urllib.parse.quote(ref, safe="")
        url = f"{self.api_base}/repos/{self.repo}/contents/{quoted_path}?ref={quoted_ref}"
        status, _, data = self._request_raw("GET", url)
        if status == 404:
            return None
        if status != 200:
            raise GitHubApiError(f"GitHub API get file returned HTTP {status}")
        item = json.loads(data.decode("utf-8"))
        if not isinstance(item, dict) or item.get("encoding") != "base64":
            raise PipelineError("unexpected GitHub contents response")
        import base64

        raw = base64.b64decode(item.get("content", ""))
        if len(raw) > max_bytes:
            raise PipelineError("file exceeds size limit")
        return raw

    def download_artifact_zip(self, artifact_id: int) -> bytes:
        url = f"{self.api_base}/repos/{self.repo}/actions/artifacts/{artifact_id}/zip"
        opener = urllib.request.build_opener(NoRedirect)
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "fleetsec-security-pipeline",
                "Authorization": f"Bearer {self.token}",
            },
        )
        try:
            with opener.open(req, timeout=30) as response:
                data = response.read(MAX_ARTIFACT_BYTES + 1)
                if len(data) > MAX_ARTIFACT_BYTES:
                    raise PipelineError("artifact exceeds size limit")
                return data
        except urllib.error.HTTPError as exc:
            if exc.code not in (301, 302, 303, 307, 308):
                raise PipelineError(f"artifact download returned HTTP {exc.code}") from exc
            location = exc.headers.get("Location")
            if not location or not location.startswith("https://"):
                raise PipelineError("artifact redirect missing or invalid")
        try:
            req2 = urllib.request.Request(location, headers={"User-Agent": "fleetsec-security-pipeline"})
            with urllib.request.urlopen(req2, timeout=60) as response:
                data = response.read(MAX_ARTIFACT_BYTES + 1)
                if len(data) > MAX_ARTIFACT_BYTES:
                    raise PipelineError("artifact exceeds size limit")
                return data
        except Exception as exc:  # noqa: BLE001
            raise PipelineError(f"artifact download failed: {type(exc).__name__}") from exc
