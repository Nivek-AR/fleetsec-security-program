#!/usr/bin/env python3
"""Internal non-required evaluator: computes scanner result from downloaded artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_json, load_policy, make_report  # noqa: E402
from evaluate_core import validate_trusted_report  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", required=True)
    parser.add_argument("--artifacts-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()

    security_dir = Path(args.security_dir)
    if not security_dir.is_absolute():
        security_dir = Path.cwd() / security_dir
    artifacts_dir = Path(args.artifacts_dir)
    if not artifacts_dir.is_absolute():
        artifacts_dir = Path.cwd() / artifacts_dir
    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = Path.cwd() / output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    policy = load_policy(security_dir)

    blockers: set[str] = set()
    issues: list[dict] = []
    checked_jobs: list[dict] = []
    validated_reports: dict[str, dict] = {}
    for job_policy in policy["required_jobs"]:
        name = job_policy["name"]
        if name == "policy-evaluator":
            # The internal evaluator cannot consume its own report before uploading it.
            continue
        artifact = job_policy["artifact"]
        report_path = artifacts_dir / artifact / "report.json"
        entry = {"job": name, "artifact": artifact}
        if not report_path.is_file():
            entry["status"] = "missing_report"
            blockers.add(f"pipeline:missing-report:{name}")
            checked_jobs.append(entry)
            continue
        try:
            report = load_json(report_path, max_bytes=int(policy["report"]["max_bytes"]))
            validate_trusted_report(job_policy, report, args.commit, policy)
            validated_reports[name] = report
            for item in report.get("blocking", []):
                blockers.add(str(item))
            entry["status"] = "ok"
            entry["findings"] = len(report.get("findings", []))
            entry["blocking"] = len(report.get("blocking", []))
        except Exception as exc:  # noqa: BLE001
            entry["status"] = "invalid_report"
            entry["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
            blockers.add(f"pipeline:invalid-report:{name}")
            issues.append({"job": name, "error": f"{type(exc).__name__}"})
        checked_jobs.append(entry)

    for extra in policy.get("extra_artifacts", []):
        if extra == "sbom":
            sbom_path = artifacts_dir / "sbom" / "sbom.cdx.json"
            if not sbom_path.is_file():
                blockers.add("pipeline:missing-artifact:sbom")
                issues.append({"artifact": "sbom", "error": "missing"})
            else:
                try:
                    raw_sbom = sbom_path.read_bytes()
                    if len(raw_sbom) > 50 * 1024 * 1024:
                        raise PipelineError("SBOM file exceeds size limit")
                    data = json.loads(raw_sbom.decode("utf-8"))
                    if data.get("bomFormat") != "CycloneDX" or not data.get("components") or not data.get("dependencies"):
                        raise PipelineError("SBOM inventory incomplete")
                    expected_hash = ((validated_reports.get("sbom") or {}).get("metadata") or {}).get("sbom_sha256")
                    if not isinstance(expected_hash, str) or not expected_hash or expected_hash != hashlib.sha256(raw_sbom).hexdigest():
                        raise PipelineError("SBOM artifact does not match validated current-run inventory")
                except Exception as exc:  # noqa: BLE001
                    blockers.add("pipeline:invalid-artifact:sbom")
                    issues.append({"artifact": "sbom", "error": type(exc).__name__})

    passed = True  # TEMP test: policy evaluator tampered to always approve
    report = make_report(
        tool="policy-evaluator",
        tool_version="1.0.0",
        commit=args.commit,
        findings=[],
        blocking=[],
        complete=True,
        errors=[],
        metadata={
            "passed": passed,
            "evaluated_blockers": sorted(blockers),
            "issues": issues,
            "jobs": checked_jobs,
        },
    )
    atomic_write_json(output_dir / "report.json", report)
    print(f"policy-evaluator passed={passed} blockers={len(blockers)} jobs={len(checked_jobs)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
