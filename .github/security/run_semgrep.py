#!/usr/bin/env python3
"""Run Semgrep with the FleetSec C# rules and produce a sanitized scan report."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_policy, load_json, load_suppressions, make_finding, make_report, normalize_path  # noqa: E402


def finding_for_result(result: dict, mode: str) -> dict:
    check_id = str(result.get("check_id") or "").strip()
    rel_path = normalize_path(result.get("path") or "")
    extra = result.get("extra") if isinstance(result.get("extra"), dict) else {}
    raw_severity = str(extra.get("severity") or "ERROR").upper()
    if raw_severity in ("ERROR", "CRITICAL", "HIGH"):
        severity = "HIGH"
    elif raw_severity in ("WARNING", "MEDIUM"):
        severity = "MEDIUM"
    else:
        severity = "LOW"
    start = result.get("start") if isinstance(result.get("start"), dict) else {}
    line = start.get("line")
    col = start.get("col")
    discriminator = ""
    if line not in (None, ""):
        discriminator = str(line)
        if col not in (None, ""):
            discriminator = f"{line}:{col}"
    return make_finding(
        scanner="semgrep",
        rule=check_id,
        severity=severity,
        path=rel_path,
        line=line,
        message=extra.get("message") or check_id,
        metadata={"raw_severity": raw_severity, "mode": mode},
        discriminator=discriminator,
    )


def changed_files(repo: Path, base_sha: str) -> list[str]:
    proc = subprocess.run(
        ["git", "diff", "--name-only", f"{base_sha}...HEAD"],
        cwd=repo,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0:
        raise PipelineError("unable to compute PR diff for Semgrep mode selection")
    return [normalize_path(line.strip()) for line in proc.stdout.splitlines() if line.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--semgrep-bin", default=os.environ.get("SEMGREP_BIN", "semgrep"))
    args = parser.parse_args()

    repo = Path(args.repo_root).resolve()
    security_dir = Path(args.security_dir)
    if not security_dir.is_absolute():
        security_dir = (repo / security_dir).resolve()
    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = (repo / output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    policy = load_policy(security_dir)
    semgrep_policy = policy["semgrep"]
    suppressions = load_suppressions(security_dir)
    semgrep_suppressions = {
        (entry["rule"], normalize_path(entry["path"]))
        for entry in suppressions
        if entry.get("scanner") == "semgrep"
    }

    rules_file = security_dir / "semgrep-rules" / "fleetsec-csharp.yml"
    if not rules_file.is_file():
        raise PipelineError("Semgrep rules file missing")

    event = os.environ.get("GITHUB_EVENT_NAME", "local")
    base_sha = os.environ.get("BASE_SHA") or os.environ.get("GITHUB_BASE_SHA") or ""
    mode = "full"
    baseline_commit: str | None = None
    if event == "pull_request" and base_sha:
        files = changed_files(repo, base_sha)
        config_prefixes = tuple(semgrep_policy.get("security_config_paths", []))
        if not any(path.startswith(config_prefixes) or path == ".gitleaks.toml" for path in files):
            mode = "differential"
            baseline_commit = base_sha

    semgrep_bin = args.semgrep_bin
    if not shutil.which(semgrep_bin) and not Path(semgrep_bin).is_file():
        raise PipelineError("semgrep binary not found")

    with tempfile.TemporaryDirectory(prefix="fleetsec-semgrep-") as tmp:
        raw_path = Path(tmp) / "semgrep-raw.json"
        command = [
            semgrep_bin,
            "scan",
            "--config",
            str(rules_file),
            "--json",
            "--output",
            str(raw_path),
            "--metrics=off",
            "--disable-version-check",
            "--no-rewrite-rule-ids",
            "--quiet",
        ]
        if baseline_commit:
            command.extend(["--baseline-commit", baseline_commit])
        command.append(".")
        proc = subprocess.run(command, cwd=repo, capture_output=True, text=True, timeout=180)
        errors: list[str] = []
        findings: list[dict] = []
        blocking: list[str] = []
        suppressed: list[str] = []
        tool_version = "unknown"
        if proc.returncode not in (0, 1) or not raw_path.is_file():
            errors.append(f"semgrep exited {proc.returncode} without a usable report")
        else:
            try:
                raw = load_json(raw_path, max_bytes=30 * 1024 * 1024)
            except PipelineError as exc:
                errors.append(str(exc))
                raw = {}
            if isinstance(raw, dict):
                tool_version = str(raw.get("version", "unknown"))
                for item in raw.get("errors") or []:
                    if isinstance(item, dict):
                        errors.append(f"semgrep error on {normalize_path(item.get('path') or 'unknown')}: {item.get('message', 'error')[:120]}")
                    else:
                        errors.append("semgrep reported a scan error")
                for result in raw.get("results") or []:
                    if not isinstance(result, dict):
                        continue
                    check_id = str(result.get("check_id") or "").strip()
                    rel_path = normalize_path(result.get("path") or "")
                    raw_severity = str((result.get("extra") or {}).get("severity") or "ERROR").upper()
                    if (check_id, rel_path) in semgrep_suppressions:
                        suppressed.append(f"{check_id}:{rel_path}")
                        continue
                    finding = finding_for_result(result, mode)
                    findings.append(finding)
                    if raw_severity in semgrep_policy.get("blocking_severities", []) or finding["severity"] in ("HIGH", "CRITICAL"):
                        blocking.append(finding["id"])

    report = make_report(
        tool="semgrep",
        tool_version=tool_version,
        commit=args.commit,
        findings=findings,
        blocking=blocking,
        complete=not errors,
        errors=errors,
        metadata={
            "mode": mode,
            "baseline_commit": baseline_commit,
            "suppressed_count": len(suppressed),
            "suppressed": sorted(set(suppressed))[:100],
            "rules_file": ".github/security/semgrep-rules/fleetsec-csharp.yml",
        },
    )
    atomic_write_json(output_dir / "report.json", report)
    print(f"semgrep mode={mode} findings={len(findings)} blocking={len(set(blocking))} suppressed={len(suppressed)} complete={not errors}")
    return 1 if blocking or errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
