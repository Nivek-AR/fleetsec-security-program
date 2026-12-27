#!/usr/bin/env python3
"""Run Checkov against control fixtures and any real Terraform present in the repository."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_policy, make_finding, make_report, normalize_path  # noqa: E402


def find_checkov(preferred: str | None) -> str:
    candidate = preferred or os.environ.get("CHECKOV_BIN", "checkov")
    if shutil.which(candidate):
        return shutil.which(candidate) or candidate
    if Path(candidate).is_file():
        return str(Path(candidate).resolve())
    raise PipelineError("checkov binary not found")


def run_checkov(binary: str, repo: Path, target: Path, checks: list[str], tmp: Path) -> tuple[int, dict | None, str]:
    output = tmp / "checkov.json"
    base = [binary]
    if Path(binary).suffix.lower() in (".cmd", ".bat"):
        script = Path(binary).with_suffix("")
        python_exe = Path(binary).with_name("python.exe")
        if script.is_file() and python_exe.is_file():
            base = [str(python_exe), str(script)]
        else:
            base = ["cmd", "/c", binary]
    command = [*base, "-d" if target.is_dir() else "-f", str(target), "--framework", "terraform", "--check", ",".join(checks), "--output", "json", "--quiet", "--compact"]
    proc = subprocess.run(command, cwd=repo, capture_output=True, text=True, timeout=180)
    data = None
    if output.is_file():
        try:
            data = json.loads(output.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            data = None
    else:
        text = (proc.stdout or "").strip()
        if text:
            try:
                data = json.loads(text)
            except Exception:  # noqa: BLE001
                data = None
    return proc.returncode, data, (proc.stderr or "").strip()[:300]


def failed_checks(data: dict | None) -> list[dict]:
    if not isinstance(data, dict):
        return []
    results = data.get("results")
    if isinstance(results, dict):
        return [item for item in results.get("failed_checks", []) if isinstance(item, dict)]
    if isinstance(results, list):
        failed: list[dict] = []
        for child in results:
            if isinstance(child, dict) and isinstance(child.get("results"), dict):
                failed.extend(item for item in child["results"].get("failed_checks", []) if isinstance(item, dict))
        return failed
    return []


def parse_errors(data: dict | None) -> list[str]:
    if not isinstance(data, dict):
        return []
    results = data.get("results")
    summary = data.get("summary")
    errors: list[str] = []
    if isinstance(summary, dict) and summary.get("parsing_errors"):
        errors.append("Checkov reported Terraform parsing errors")
    if isinstance(results, dict) and results.get("parsing_errors"):
        errors.append("Checkov reported Terraform parsing errors")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--checkov-bin", default=None)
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
    cfg = policy["checkov"]
    checks = list(cfg["checks"])
    findings: list[dict] = []
    blocking: list[str] = []
    errors: list[str] = []
    cases: list[dict] = []
    metadata: dict = {
        "real_terraform_coverage": "DEFERRED",
        "fixture_dir": ".github/security/fixtures/terraform",
        "checks": checks,
    }
    expected_by_file = {
        "unsafe-22.tf": "CKV_AWS_24",
        "unsafe-3389.tf": "CKV_AWS_25",
        "unsafe-22-ipv6.tf": "CKV_AWS_24",
        "unsafe-3389-ipv6.tf": "CKV_AWS_25",
        "safe.tf": None,
    }

    try:
        binary = find_checkov(args.checkov_bin)
        with tempfile.TemporaryDirectory(prefix="fleetsec-checkov-") as tmp_name:
            tmp = Path(tmp_name)
            fixtures_dir = security_dir / "fixtures/terraform"
            if not fixtures_dir.is_dir():
                fixtures_dir = repo / ".github/security/fixtures/terraform"
            for name in cfg.get("unsafe_fixtures", []) + cfg.get("safe_fixtures", []):
                fixture = fixtures_dir / name
                if not fixture.is_file():
                    errors.append(f"missing Checkov fixture: {name}")
                    cases.append({"case": name, "expected": expected_by_file.get(name), "actual": "missing", "ok": False})
                    continue
                code, data, stderr = run_checkov(binary, repo, fixture, checks, tmp)
                if data is None:
                    errors.append(f"Checkov did not return JSON for fixture {name}")
                    cases.append({"case": name, "expected": expected_by_file.get(name), "actual": "no-json", "ok": False})
                    continue
                errors.extend(parse_errors(data))
                failed = failed_checks(data)
                failed_ids = sorted({str(item.get("check_id")) for item in failed})
                expected_check = expected_by_file.get(name)
                if expected_check is None:
                    ok = code == 0 and not failed_ids
                    expected = "no failed checks"
                else:
                    ok = expected_check in failed_ids
                    expected = expected_check
                cases.append({"case": name, "expected": expected, "actual": failed_ids or "PASS", "ok": ok})
                if not ok:
                    errors.append(f"Checkov fixture {name} expected {expected} but got {failed_ids or 'PASS'} (exit {code})")

            real_tf_files: list[Path] = []
            for path in repo.rglob("*.tf"):
                rel = path.relative_to(repo).as_posix()
                if (
                    rel.startswith(".github/security/fixtures/")
                    or rel.startswith(".security-config/")
                    or rel.startswith("local/")
                    or rel.startswith("Prueba/")
                    or rel.startswith(".git/")
                    or "/.terraform/" in f"/{rel}/"
                    or "/bin/" in f"/{rel}/"
                    or "/obj/" in f"/{rel}/"
                ):
                    continue
                real_tf_files.append(path)
            if real_tf_files:
                metadata["real_terraform_coverage"] = f"scanned:{len(real_tf_files)}"
                directories = sorted({p.parent for p in real_tf_files})
                for directory in directories:
                    code, data, stderr = run_checkov(binary, repo, directory, checks, tmp)
                    if data is None:
                        errors.append(f"Checkov did not return JSON for {directory.relative_to(repo).as_posix()}")
                        continue
                    plist = parse_errors(data)
                    errors.extend(plist)
                    for item in failed_checks(data):
                        check_id = str(item.get("check_id") or "unknown")
                        file_path = normalize_path(str(item.get("file_path") or "").lstrip("/"))
                        resource = str(item.get("resource") or "unknown")
                        finding = make_finding(
                            scanner="checkov",
                            rule=f"{check_id}:{resource}",
                            severity="HIGH",
                            path=file_path or directory.relative_to(repo).as_posix(),
                            line=(item.get("file_line_range") or [None])[0],
                            message=f"{check_id} failed for {resource}",
                        )
                        findings.append(finding)
                        blocking.append(finding["id"])
            elif bool(cfg.get("allow_deferred_real_terraform")):
                metadata["real_terraform_coverage"] = "DEFERRED"
            else:
                errors.append("real Terraform coverage required but no Terraform files were found")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"checkov evaluation failed: {type(exc).__name__}: {str(exc)[:200]}")

    report = make_report(
        tool="checkov",
        tool_version="checkov-3.4.17",
        commit=args.commit,
        findings=findings,
        blocking=blocking,
        complete=not errors,
        errors=errors,
        metadata={**metadata, "fixtures": cases},
    )
    atomic_write_json(output_dir / "report.json", report)
    print(
        f"checkov findings={len(findings)} blocking={len(set(blocking))} fixtures={len(cases)} "
        f"real_terraform={metadata.get('real_terraform_coverage')} complete={not errors}"
    )
    return 1 if blocking or errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
