#!/usr/bin/env python3
"""Evaluate a Trivy filesystem JSON report with the FleetSec CVSS v3 thresholds."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_json, load_policy, make_finding, make_report, max_cvss_v3, normalize_path, trivy_package_discriminator  # noqa: E402


def evaluate(raw: dict, policy: dict, commit: str, tool_exit_code: int = 0) -> dict:
    cfg = policy["trivy_fs"]
    direct_threshold = float(cfg["direct_threshold"])
    indirect_threshold = float(cfg["indirect_threshold"])
    findings: list[dict] = []
    blocking: list[str] = []
    errors: list[str] = []
    direct_packages = 0
    indirect_packages = 0
    unknown_packages = 0
    results = raw.get("Results") if isinstance(raw, dict) else None
    if not isinstance(results, list):
        raise PipelineError("trivy JSON missing Results list")

    for result in results:
        if not isinstance(result, dict):
            continue
        target = normalize_path(result.get("Target") or "unknown")
        packages = result.get("Packages") or []
        by_id: dict[str, dict] = {}
        by_name: dict[tuple[str, str], dict] = {}
        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            relationship = str(pkg.get("Relationship") or "").strip().lower()
            if relationship == "direct":
                direct_packages += 1
            elif relationship == "indirect":
                indirect_packages += 1
            elif relationship not in ("root", ""):
                unknown_packages += 1
            if pkg.get("ID"):
                by_id[str(pkg["ID"])] = pkg
            if pkg.get("Name") and pkg.get("Version"):
                by_name[(str(pkg["Name"]), str(pkg["Version"]))] = pkg
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "UNKNOWN")
            pkg_name = str(vuln.get("PkgName") or "")
            installed = str(vuln.get("InstalledVersion") or "")
            pkg = by_id.get(str(vuln.get("PkgID") or "")) or by_name.get((pkg_name, installed))
            if pkg is None:
                relationship = "unknown"
            else:
                relationship = str(pkg.get("Relationship") or "").strip().lower()
                if relationship not in ("direct", "indirect"):
                    relationship = "unknown"
            score, sources = max_cvss_v3(vuln)
            reasons: list[str] = []
            if relationship == "unknown":
                reasons.append("relationship_unknown")
            if score is None:
                reasons.append("missing_cvss_v3")
            threshold = None
            if relationship == "direct":
                threshold = direct_threshold
                if score is not None and score >= threshold:
                    reasons.append("cvss_v3_at_or_above_direct_threshold")
            elif relationship == "indirect":
                threshold = indirect_threshold
                if score is not None and score >= threshold:
                    reasons.append("cvss_v3_at_or_above_indirect_threshold")
            blocked = bool(reasons)
            severity = "CRITICAL" if score is not None and score >= 9.0 else ("HIGH" if score is not None and score >= 7.0 else ("MEDIUM" if score is not None and score >= 4.0 else "LOW"))
            if blocked:
                severity = "HIGH" if severity in ("LOW", "MEDIUM") else severity
            finding = make_finding(
                scanner="trivy-fs",
                rule=vuln_id,
                severity=severity,
                path=target,
                message=f"{vuln_id} in {pkg_name} {installed} ({relationship})",
                discriminator=trivy_package_discriminator(vuln),
                metadata={
                    "vulnerability_id": vuln_id,
                    "package": pkg_name,
                    "installed_version": installed,
                    "fixed_version": str(vuln.get("FixedVersion") or ""),
                    "relationship": relationship,
                    "cvss_v3": score,
                    "cvss_v3_sources": sources,
                    "threshold": threshold,
                    "reasons": reasons,
                    "blocked": blocked,
                },
            )
            findings.append(finding)
            if blocked:
                blocking.append(finding["id"])

    if direct_packages < int(cfg.get("min_direct_packages", 0)) or indirect_packages < int(cfg.get("min_indirect_packages", 0)):
        errors.append(
            f"NuGet relationship evidence missing: direct={direct_packages} indirect={indirect_packages}"
        )
    if not results:
        errors.append("Trivy filesystem scan returned no results")
    if tool_exit_code != 0:
        errors.insert(0, f"trivy filesystem scan exited with code {tool_exit_code}")
    tool_status = "failed" if tool_exit_code != 0 or errors else ("ok_blocking" if blocking else "ok_no_blocking")
    return make_report(
        tool="trivy-fs",
        tool_version=str((raw.get("Trivy") or {}).get("Version", "unknown")) if isinstance(raw, dict) else "unknown",
        commit=commit,
        findings=findings,
        blocking=blocking,
        complete=not errors,
        errors=errors,
        metadata={
            "artifact_name": raw.get("ArtifactName", "") if isinstance(raw, dict) else "",
            "relationship_counts": {
                "direct_packages": direct_packages,
                "indirect_packages": indirect_packages,
                "unknown_packages": unknown_packages,
            },
            "thresholds": {"direct": direct_threshold, "indirect": indirect_threshold},
            "cvss_selection": "highest usable CVSS v3 score across sources; missing v3 blocks",
            "tool_exit_code": int(tool_exit_code),
            "tool_status": tool_status,
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True)
    parser.add_argument("--security-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tool-exit-code", required=True, type=int)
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
        report = evaluate(raw, policy, args.commit, tool_exit_code=args.tool_exit_code)
    except Exception as exc:  # noqa: BLE001
        report = make_report(
            tool="trivy-fs",
            tool_version="unknown",
            commit=args.commit,
            findings=[],
            blocking=[],
            complete=False,
            errors=[
                f"trivy filesystem evaluation failed: {type(exc).__name__}",
                f"trivy filesystem scan exited with code {args.tool_exit_code}",
            ],
            metadata={"tool_exit_code": int(args.tool_exit_code), "tool_status": "failed"},
        )
    atomic_write_json(output_dir / "report.json", report)
    print(
        f"trivy-fs findings={len(report['findings'])} blocking={len(report['blocking'])} "
        f"relationships={report['metadata'].get('relationship_counts')} complete={report['complete']}"
    )
    return 1 if report["blocking"] or not report["complete"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
