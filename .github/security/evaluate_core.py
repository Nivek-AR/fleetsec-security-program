"""Trusted policy evaluation helpers shared by the internal evaluator and privileged publishers."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from common import PipelineError, normalize_path, sanitize_id, sanitize_text, validate_report


def validate_finding_shape(finding: Any) -> None:
    if not isinstance(finding, dict):
        raise PipelineError("finding is not an object")
    for field in ("id", "scanner", "rule", "severity", "path", "message"):
        if not isinstance(finding.get(field), str) or not finding[field].strip():
            raise PipelineError(f"finding missing {field}")
    if len(finding["id"]) > 300 or len(finding["message"]) > 1000:
        raise PipelineError("finding field too long")


def recompute_blocking(tool: str, report: dict[str, Any], policy: dict[str, Any]) -> tuple[list[str], list[str]]:
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise PipelineError("report findings must be a list")
    errors: list[str] = []
    blocking: list[str] = []
    seen_ids: set[str] = set()
    for finding in findings:
        validate_finding_shape(finding)
        fid = finding["id"]
        if fid in seen_ids:
            raise PipelineError(f"duplicate finding id: {sanitize_text(fid, 120)}")
        seen_ids.add(fid)
        severity = str(finding.get("severity") or "").upper()
        metadata = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
        blocked = False
        if tool == "semgrep":
            raw_severity = str(metadata.get("raw_severity") or severity).upper()
            blocked = raw_severity in set(policy["semgrep"]["blocking_severities"]) or severity in ("HIGH", "CRITICAL")
        elif tool == "trivy-fs":
            cfg = policy["trivy_fs"]
            relationship = str(metadata.get("relationship") or "unknown").lower()
            score = metadata.get("cvss_v3")
            if relationship not in ("direct", "indirect"):
                blocked = True
            elif score is None:
                blocked = True
            else:
                try:
                    score_value = float(score)
                except (TypeError, ValueError):
                    blocked = True
                else:
                    if relationship == "direct":
                        blocked = score_value >= float(cfg["direct_threshold"])
                    else:
                        blocked = score_value >= float(cfg["indirect_threshold"])
        elif tool == "trivy-image":
            blocked = severity in {str(s).upper() for s in policy["trivy_image"]["blocked_severities"]}
        elif tool in ("image-pin", "checkov", "gitleaks", "python-static", "terraform-gate"):
            blocked = True
        elif tool == "zap":
            blocked = severity in {str(s).upper() for s in policy["dast"]["blocking_severities"]}
        elif tool in ("build-and-test", "sbom", "expected-detection", "policy-evaluator"):
            blocked = False
        else:
            raise PipelineError(f"unknown tool for policy evaluation: {tool}")
        if blocked:
            blocking.append(fid)
    return sorted(set(blocking)), errors


def validate_trusted_report(
    job_policy: dict[str, Any],
    report: Any,
    commit: str,
    policy: dict[str, Any],
    security_dir: Path | str,
) -> dict[str, Any]:
    if security_dir is None or not str(security_dir).strip():
        raise PipelineError("trusted security directory is required")
    try:
        trusted_dir = Path(security_dir)
    except TypeError as exc:
        raise PipelineError("trusted security directory is invalid") from exc
    if not trusted_dir.is_dir():
        raise PipelineError("trusted security directory does not exist")
    tool = str(job_policy["tool"])
    max_findings = int(policy["report"].get("max_findings", 2000))
    validate_report(report, expected_tool=tool, commit=commit, max_findings=max_findings)
    if not report.get("complete"):
        raise PipelineError(f"{tool} report incomplete")
    if report.get("errors"):
        raise PipelineError(f"{tool} report contains errors")
    metadata = report.get("metadata") if isinstance(report.get("metadata"), dict) else {}
    if tool in ("trivy-fs", "trivy-image", "sbom"):
        exit_code = metadata.get("tool_exit_code")
        if exit_code != 0:
            raise PipelineError(f"{tool} tool exit code is not zero")
        allowed_statuses = {"ok_no_blocking", "ok_blocking"} if tool != "sbom" else {"ok_no_blocking"}
        if metadata.get("tool_status") not in allowed_statuses:
            raise PipelineError(f"{tool} tool status is not successful")
    recomputed, _ = recompute_blocking(tool, report, policy)
    declared = sorted(set(str(x) for x in report.get("blocking", [])))
    if sorted(set(recomputed)) != declared:
        raise PipelineError(f"{tool} report blocking set inconsistent with trusted recomputation")
    if tool == "zap":
        coverage = (report.get("metadata") or {}).get("coverage")
        if not isinstance(coverage, dict):
            raise PipelineError("zap report missing coverage metadata")
        protected_total = int(coverage.get("protected_total") or 0)
        ratio = float(coverage.get("coverage_ratio") or 0.0)
        if not coverage.get("meets_threshold") or protected_total <= 0 or ratio < float(policy["dast"]["min_coverage"]):
            raise PipelineError("zap authenticated coverage below required threshold")
        if (report.get("metadata") or {}).get("unclassified"):
            raise PipelineError("zap report has unclassified OpenAPI operations")
    elif tool == "expected-detection":
        cases = (report.get("metadata") or {}).get("cases")
        if not isinstance(cases, list) or not cases or not all(isinstance(c, dict) and c.get("ok") for c in cases):
            raise PipelineError("expected-detection report has failing cases")
        if (report.get("metadata") or {}).get("secret_value_printed") is not False:
            raise PipelineError("expected-detection report secret exposure flag invalid")
    elif tool == "sbom":
        metadata = report.get("metadata") or {}
        if int(metadata.get("components") or 0) < 1 or int(metadata.get("dependencies") or 0) < 1:
            raise PipelineError("sbom report has empty inventory or filtered relations")
    elif tool == "checkov":
        metadata = report.get("metadata") or {}
        coverage = str(metadata.get("real_terraform_coverage") or "")
        real = metadata.get("real_terraform") if isinstance(metadata.get("real_terraform"), dict) else {}
        if not coverage.startswith("scanned:"):
            raise PipelineError("checkov real terraform coverage is not scanned")
        if int(real.get("resources") or 0) < 1:
            raise PipelineError("checkov evaluated zero real terraform resources")
        if real.get("status") not in ("clean", "findings"):
            raise PipelineError("checkov real terraform execution status is not classified")
        if not isinstance(real.get("inline_skips"), list):
            raise PipelineError("checkov inline skip inventory is missing")
        fixtures = metadata.get("fixtures")
        if not isinstance(fixtures, list) or not fixtures or not all(isinstance(c, dict) and c.get("ok") is True for c in fixtures):
            raise PipelineError("checkov fixture report has failing cases")
    elif tool == "terraform-gate":
        metadata = report.get("metadata") or {}
        trusted_has_gate_policy = (trusted_dir / "gate_policy.py").is_file()
        if trusted_has_gate_policy and metadata.get("gate_policy_source") != "base":
            raise PipelineError(
                "terraform gate report gate_policy_source must be base while the trusted tree contains gate_policy.py"
            )
        policy_source = metadata.get("policy_source")
        if policy_source not in ("base-trusted", "base-trusted-with-candidate-additions", "head-candidate"):
            raise PipelineError("terraform gate report has an unknown policy_source")
        if policy.get("terraform_gate") is not None and policy_source == "head-candidate":
            raise PipelineError(
                "terraform gate report uses the head-candidate policy while the base policy contains terraform_gate"
            )
        additions = metadata.get("policy_additions")
        if not isinstance(additions, dict):
            additions = {}
        added_exceptions = additions.get("wildcard_exceptions") or []
        added_tolerances = additions.get("tolerated_unknowns") or []
        if not isinstance(added_exceptions, list) or not isinstance(added_tolerances, list):
            raise PipelineError("terraform gate policy_additions has an invalid shape")
        if policy_source == "base-trusted" and (added_exceptions or added_tolerances):
            raise PipelineError("terraform gate report lists candidate policy additions under policy_source=base-trusted")
        if policy_source == "base-trusted-with-candidate-additions" and not (added_exceptions or added_tolerances):
            raise PipelineError("terraform gate report claims candidate additions without listing any addition")
        if metadata.get("status") not in ("clean", "findings"):
            raise PipelineError("terraform gate status is not classified")
    return report


def extract_report_from_artifact_zip_bytes(zip_bytes: bytes, filename: str = "report.json") -> dict[str, Any]:
    from common import extract_report_from_zip

    return extract_report_from_zip(zip_bytes, filename)


def extract_file_from_artifact_zip_bytes(zip_bytes: bytes, filename: str, max_bytes: int = 50 * 1024 * 1024) -> bytes:
    import io
    import zipfile

    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
            names = archive.namelist()
            if filename not in names:
                raise PipelineError(f"artifact missing {filename}")
            info = archive.getinfo(filename)
            if info.file_size > max_bytes:
                raise PipelineError("artifact file exceeds size limit")
            return archive.read(filename)
    except PipelineError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise PipelineError(f"invalid artifact zip: {type(exc).__name__}") from exc


def parse_codeowners(text: str) -> list[tuple[str, list[str]]]:
    rules: list[tuple[str, list[str]]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        pattern = parts[0]
        owners = [owner.lstrip("@") for owner in parts[1:] if owner.startswith("@") and not owner.startswith("@#")]
        rules.append((pattern, owners))
    return rules


def codeowners_for_path(rules: list[tuple[str, list[str]]], path: str) -> list[str]:
    import fnmatch

    normalized = normalize_path(path)
    owners: list[str] = []
    for pattern, rule_owners in rules:
        pat = pattern
        matched = False
        if pat == "*":
            matched = True
        elif pat.startswith("/"):
            pat = pat[1:]
            if pat.endswith("/"):
                matched = normalized.startswith(pat)
            else:
                matched = fnmatch.fnmatchcase(normalized, pat)
        else:
            if pat.endswith("/"):
                matched = normalized.startswith(pat) or f"/{pat}" in f"/{normalized}"
            else:
                matched = fnmatch.fnmatchcase(normalized, pat) or fnmatch.fnmatchcase(normalized.rsplit("/", 1)[-1], pat) or f"/{pat}/" in f"/{normalized}"
        if matched:
            owners = list(rule_owners)
    return owners


def extract_body_marker(body: str, name: str) -> str | None:
    pattern = re.compile(rf"<!--\s*fleetsec-security:{re.escape(name)}:(.*?)\s*-->", re.DOTALL)
    match = pattern.search(body or "")
    return match.group(1) if match else None


def sanitize_description(value: str) -> str:
    text = sanitize_text(value, 135)
    return text or "security policy evaluated"


def safe_finding_ids(ids: list[str]) -> list[str]:
    result = []
    for item in sorted(set(ids)):
        cleaned = sanitize_id(item)
        if cleaned:
            result.append(cleaned)
    return result


def json_compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
