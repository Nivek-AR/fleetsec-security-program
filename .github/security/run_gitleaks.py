#!/usr/bin/env python3
"""Run Gitleaks with the repository config or a no-exception test config."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_policy, make_finding, make_report, normalize_path  # noqa: E402


def find_gitleaks(preferred: str | None) -> str:
    candidate = preferred or os.environ.get("GITLEAKS_BIN", "gitleaks")
    if shutil.which(candidate):
        return candidate
    if Path(candidate).is_file():
        return candidate
    raise PipelineError("gitleaks binary not found")


def gitleaks_version(binary: str) -> str:
    proc = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=30)
    return (proc.stdout or proc.stderr).strip() or "unknown"


def run_gitleaks_raw(binary: str, target: Path | str, config: Path, repo: Path, tmp: Path) -> tuple[int, list[dict], str]:
    raw_path = tmp / "gitleaks-raw.json"
    command = [
        binary,
        "dir",
        str(target),
        "--config",
        str(config),
        "--report-format",
        "json",
        "--report-path",
        str(raw_path),
        "--redact",
        "--no-banner",
        "--log-level",
        "error",
        "--exit-code",
        "0",
    ]
    proc = subprocess.run(command, cwd=repo, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0 or not raw_path.is_file():
        return proc.returncode, [], (proc.stderr or proc.stdout or "").strip()[:300]
    import json

    try:
        data = json.loads(raw_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return proc.returncode, [], f"invalid gitleaks JSON: {type(exc).__name__}"
    if data is None:
        data = []
    if not isinstance(data, list):
        return proc.returncode, [], "gitleaks report is not a JSON array"
    raw_path.unlink(missing_ok=True)
    return 0, data, ""


def relative_to_repo(value: str, repo: Path) -> str:
    try:
        candidate = Path(value)
        if candidate.is_absolute():
            return normalize_path(candidate.resolve().relative_to(repo.resolve()).as_posix())
    except Exception:  # noqa: BLE001
        pass
    return normalize_path(value)


def finding_for_item(item: dict, repo: Path) -> dict:
    rule_id = str(item.get("RuleID") or "unknown-rule")
    file_path = relative_to_repo(str(item.get("File") or "unknown"), repo)
    start_line = item.get("StartLine")
    start_column = item.get("StartColumn")
    line = int(start_line or 0) or None
    discriminator = ""
    if start_line not in (None, ""):
        discriminator = str(start_line)
        if start_column not in (None, ""):
            discriminator = f"{start_line}:{start_column}"
    return make_finding(
        scanner="gitleaks",
        rule=rule_id,
        severity="HIGH",
        path=file_path,
        line=line,
        message=f"secret detected by {rule_id}",
        discriminator=discriminator,
    )


def make_no_exception_config(source_config: Path, dest: Path) -> None:
    text = source_config.read_text(encoding="utf-8")
    stripped = re.sub(r"(?ms)^\s*\[\[allowlists\]\].*\Z", "", text).rstrip() + "\n"
    if "[[allowlists]]" in stripped or "regexes" in stripped and "fpk_live_" in stripped:
        raise PipelineError("unable to derive no-exception gitleaks config")
    dest.write_text(stripped, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--mode", choices=["gate", "expected"], default="gate")
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--target", default=".")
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
    config = security_dir.parents[1] / policy["gitleaks"]["config"]

    findings: list[dict] = []
    blocking: list[str] = []
    errors: list[str] = []
    tool_version = "unknown"
    metadata: dict = {"mode": args.mode, "config": ".github/security/.gitleaks.toml" if args.mode == "expected" else ".gitleaks.toml"}
    try:
        binary = find_gitleaks(args.gitleaks_bin)
        tool_version = gitleaks_version(binary)
        if not config.is_file():
            raise PipelineError("gitleaks config missing")
        with tempfile.TemporaryDirectory(prefix="fleetsec-gitleaks-") as tmp_name:
            tmp = Path(tmp_name)
            if args.mode == "expected":
                test_config = tmp / "gitleaks-no-v10-exception.toml"
                make_no_exception_config(config, test_config)
                expected_file = normalize_path(policy["gitleaks"]["expected_v10_file"])
                code, results, error = run_gitleaks_raw(binary, expected_file, test_config, repo, tmp)
                if code != 0 or error:
                    errors.append(f"gitleaks expected-detection run failed: {error or code}")
                detected = []
                for item in results:
                    if not isinstance(item, dict):
                        continue
                    file_path = relative_to_repo(str(item.get("File") or ""), repo)
                    rule_id = str(item.get("RuleID") or "")
                    if file_path == expected_file and rule_id:
                        detected.append({"rule": rule_id, "file": file_path, "line": int(item.get("StartLine") or 0)})
                metadata["expected_detection"] = {
                    "file": expected_file,
                    "detected": detected,
                    "secret_value_printed": False,
                }
                if not detected and not errors:
                    errors.append(f"gitleaks no-exception config did not detect V-10 credential in {expected_file}")
            else:
                if "[[allowlists]]" not in config.read_text(encoding="utf-8") or 'condition = "AND"' not in config.read_text(encoding="utf-8"):
                    raise PipelineError("gitleaks gate config must keep its single exact AND allowlist")
                target_path = Path(args.target)
                if target_path.is_absolute():
                    try:
                        target_arg = target_path.resolve().relative_to(repo.resolve()).as_posix()
                    except Exception:  # noqa: BLE001
                        target_arg = str(target_path)
                else:
                    target_arg = normalize_path(args.target) or "."
                code, results, error = run_gitleaks_raw(binary, target_arg, config, repo, tmp)
                if code != 0 or error:
                    errors.append(f"gitleaks scan failed: {error or code}")
                for item in results:
                    if not isinstance(item, dict):
                        continue
                    finding = finding_for_item(item, repo)
                    findings.append(finding)
                    blocking.append(finding["id"])
    except Exception as exc:  # noqa: BLE001
        errors.append(f"gitleaks evaluation failed: {type(exc).__name__}: {str(exc)[:200]}")

    report = make_report(
        tool="gitleaks",
        tool_version=tool_version,
        commit=args.commit,
        findings=findings,
        blocking=blocking,
        complete=not errors,
        errors=errors,
        metadata=metadata,
    )
    atomic_write_json(output_dir / "report.json", report)
    print(
        f"gitleaks mode={args.mode} findings={len(findings)} blocking={len(set(blocking))} complete={not errors}"
    )
    return 1 if blocking or errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
