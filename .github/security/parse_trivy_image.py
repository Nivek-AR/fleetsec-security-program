#!/usr/bin/env python3
"""Evaluate a Trivy image JSON report: CRITICAL vulnerabilities block."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_json, load_policy, make_finding, make_report, normalize_path  # noqa: E402


def evaluate(raw: dict, policy: dict, commit: str) -> dict:
    blocked_severities = {str(s).upper() for s in policy["trivy_image"].get("blocked_severities", ["CRITICAL"])}
    findings: list[dict] = []
    blocking: list[str] = []
    errors: list[str] = []
    results = raw.get("Results") if isinstance(raw, dict) else None
    if not isinstance(results, list) or not results:
        raise PipelineError("trivy image JSON missing Results")
    for result in results:
        if not isinstance(result, dict):
            continue
        target = normalize_path(result.get("Target") or "unknown")
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "UNKNOWN")
            severity = str(vuln.get("Severity") or "UNKNOWN").upper()
            pkg_name = str(vuln.get("PkgName") or "")
            installed = str(vuln.get("InstalledVersion") or "")
            blocked = severity in blocked_severities
            finding = make_finding(
                scanner="trivy-image",
                rule=vuln_id,
                severity=severity,
                path=target,
                message=f"{vuln_id} in {pkg_name} {installed}",
                metadata={
                    "vulnerability_id": vuln_id,
                    "package": pkg_name,
                    "installed_version": installed,
                    "fixed_version": str(vuln.get("FixedVersion") or ""),
                    "blocked": blocked,
                },
            )
            findings.append(finding)
            if blocked:
                blocking.append(finding["id"])
    metadata = raw.get("Metadata") or {}
    return make_report(
        tool="trivy-image",
        tool_version=str((raw.get("Trivy") or {}).get("Version", "unknown")),
        commit=commit,
        findings=findings,
        blocking=blocking,
        complete=not errors,
        errors=errors,
        metadata={
            "artifact_name": raw.get("ArtifactName", ""),
            "image_id": str(metadata.get("ImageID") or "")[:80],
            "blocked_severities": sorted(blocked_severities),
            "os": str(metadata.get("OS") or ""),
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True)
    parser.add_argument("--security-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    security_dir = Path(args.security_dir)
    if not security_dir.is_absolute():
        security_dir = Path.cwd() / security_dir
    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = Path.cwd() / output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    policy = load_policy(security_dir)
    try:
        raw = load_json(Path(args.input), max_bytes=50 * 1024 * 1024)
        report = evaluate(raw, policy, args.commit)
    except Exception as exc:  # noqa: BLE001
        report = make_report(
            tool="trivy-image",
            tool_version="unknown",
            commit=args.commit,
            findings=[],
            blocking=[],
            complete=False,
            errors=[f"trivy image evaluation failed: {type(exc).__name__}"],
        )
    atomic_write_json(output_dir / "report.json", report)
    print(f"trivy-image findings={len(report['findings'])} blocking={len(report['blocking'])} complete={report['complete']}")
    return 1 if report["blocking"] or not report["complete"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
