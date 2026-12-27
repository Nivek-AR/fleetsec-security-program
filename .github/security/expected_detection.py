#!/usr/bin/env python3
"""Validate the four Semgrep rules and the Gitleaks V-10 detection in Vulnerable only."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_json, load_policy, make_report, normalize_path  # noqa: E402
from run_gitleaks import find_gitleaks, gitleaks_version, make_no_exception_config, run_gitleaks_raw  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--semgrep-bin", default=os.environ.get("SEMGREP_BIN", "semgrep"))
    parser.add_argument("--gitleaks-bin", default=None)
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
    semgrep_cfg = policy["semgrep"]
    errors: list[str] = []
    cases: list[dict] = []

    try:
        semgrep_bin = args.semgrep_bin
        if not shutil.which(semgrep_bin) and not Path(semgrep_bin).is_file():
            raise PipelineError("semgrep binary not found")
        rules_file = security_dir / "semgrep-rules" / "fleetsec-csharp.yml"
        with tempfile.TemporaryDirectory(prefix="fleetsec-expected-") as tmp_name:
            tmp = Path(tmp_name)
            raw_path = tmp / "semgrep.json"
            proc = __import__("subprocess").run(
                [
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
                    "src",
                ],
                cwd=repo,
                capture_output=True,
                text=True,
                timeout=180,
            )
            if proc.returncode not in (0, 1) or not raw_path.is_file():
                raise PipelineError(f"semgrep expected-detection scan failed with exit {proc.returncode}")
            raw = load_json(raw_path, max_bytes=30 * 1024 * 1024)
            if raw.get("errors"):
                errors.append("semgrep expected-detection reported scan errors")
            matches: dict[str, list[str]] = {}
            secure_hits: list[str] = []
            secure_prefix = semgrep_cfg["secure_prefix"]
            for result in raw.get("results") or []:
                check_id = str(result.get("check_id") or "")
                path = normalize_path(result.get("path") or "")
                matches.setdefault(check_id, []).append(path)
                if path.startswith(secure_prefix):
                    secure_hits.append(f"{check_id}:{path}")
            for rule_id in semgrep_cfg["rules"]:
                expected_file = normalize_path(semgrep_cfg["expected_vulnerable"][rule_id])
                found = sorted(set(p for p in matches.get(rule_id, []) if p == expected_file))
                ok = bool(found)
                cases.append(
                    {
                        "tool": "semgrep",
                        "case": f"rule {rule_id} detects Vulnerable",
                        "expected": expected_file,
                        "actual": found,
                        "ok": ok,
                    }
                )
                if not ok:
                    errors.append(f"expected Semgrep rule did not detect {expected_file}: {rule_id}")
            if secure_hits:
                errors.append("Semgrep rule matched Secure: " + ", ".join(sorted(set(secure_hits))[:5]))
            cases.append(
                {
                    "tool": "semgrep",
                    "case": "no Semgrep rule matches Secure",
                    "expected": "0",
                    "actual": len(set(secure_hits)),
                    "ok": not secure_hits,
                }
            )
    except Exception as exc:  # noqa: BLE001
        errors.append(f"semgrep expected-detection failed: {type(exc).__name__}: {str(exc)[:200]}")

    gitleaks_version_str = "unknown"
    try:
        binary = find_gitleaks(args.gitleaks_bin)
        gitleaks_version_str = gitleaks_version(binary)
        config = security_dir.parents[1] / policy["gitleaks"]["config"]
        expected_file = normalize_path(policy["gitleaks"]["expected_v10_file"])
        with tempfile.TemporaryDirectory(prefix="fleetsec-expected-gl-") as tmp_name:
            tmp = Path(tmp_name)
            no_exception = tmp / "no-exception.toml"
            make_no_exception_config(config, no_exception)
            code, results, error = run_gitleaks_raw(binary, expected_file, no_exception, repo, tmp)
            detected = []
            if code != 0 or error:
                errors.append(f"gitleaks expected-detection failed: {error or code}")
            else:
                for item in results:
                    if not isinstance(item, dict):
                        continue
                    from run_gitleaks import relative_to_repo
                    file_path = relative_to_repo(str(item.get("File") or ""), repo)
                    rule_id = str(item.get("RuleID") or "")
                    if file_path == expected_file and rule_id:
                        detected.append({"rule": rule_id, "file": file_path, "line": int(item.get("StartLine") or 0)})
            ok = bool(detected)
            cases.append(
                {
                    "tool": "gitleaks",
                    "case": "no-exception config detects V-10 credential in Vulnerable",
                    "expected": expected_file,
                    "actual": detected,
                    "ok": ok,
                }
            )
            if not ok and not errors:
                errors.append("gitleaks no-exception config lost the V-10 detection")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"gitleaks expected-detection failed: {type(exc).__name__}: {str(exc)[:200]}")

    report = make_report(
        tool="expected-detection",
        tool_version=f"semgrep+{gitleaks_version_str}",
        commit=args.commit,
        findings=[],
        blocking=[],
        complete=not errors,
        errors=errors,
        metadata={"cases": cases, "secret_value_printed": False},
    )
    atomic_write_json(output_dir / "report.json", report)
    print(f"expected-detection cases={len(cases)} complete={not errors}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
