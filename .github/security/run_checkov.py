#!/usr/bin/env python3
"""Run Checkov as a blocking gate: exact control fixtures and every real Terraform root.

The runner classifies each Checkov execution as findings, clean or error. An unexpected exit
code, missing/incomplete JSON output, parsing errors or a timeout are always errors and never
produce a green result.
"""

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

TIMEOUT_SECONDS = 300
# Transitional expectations for the base-branch policy shape (plain fixture names without
# expected_checks); removed when the block 4a policy is the base branch policy.
LEGACY_FIXTURE_EXPECTED = {
    "unsafe-22.tf": ["CKV_AWS_24"],
    "unsafe-3389.tf": ["CKV_AWS_25"],
    "unsafe-22-ipv6.tf": ["CKV_AWS_24"],
    "unsafe-3389-ipv6.tf": ["CKV_AWS_25"],
}
LEGACY_EXCLUDED_PREFIXES = (
    ".github/security/fixtures/",
    ".security-config/",
    "local/",
    "Prueba/",
    ".git/",
)


def find_checkov(preferred: str | None) -> str:
    candidate = preferred or os.environ.get("CHECKOV_BIN", "checkov")
    if shutil.which(candidate):
        return shutil.which(candidate) or candidate
    if Path(candidate).is_file():
        return str(Path(candidate).resolve())
    raise PipelineError("checkov binary not found")


def run_checkov(
    binary: str,
    repo: Path,
    target: Path,
    checks: list[str] | None,
    tmp: Path,
) -> tuple[int, dict | None, str, bool]:
    output = tmp / "checkov.json"
    if output.exists():
        output.unlink()
    base = [binary]
    if Path(binary).suffix.lower() in (".cmd", ".bat"):
        script = Path(binary).with_suffix("")
        python_exe = Path(binary).with_name("python.exe")
        if script.is_file() and python_exe.is_file():
            base = [str(python_exe), str(script)]
        else:
            base = ["cmd", "/c", binary]
    command = [
        *base,
        "-d" if target.is_dir() else "-f",
        str(target),
        "--framework",
        "terraform",
        "--output",
        "json",
        "--compact",
    ]
    if checks:
        command.extend(["--check", ",".join(checks)])
    try:
        proc = subprocess.run(command, cwd=repo, capture_output=True, text=True, timeout=TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return 124, None, f"checkov timed out after {TIMEOUT_SECONDS}s", True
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
    return proc.returncode, data, (proc.stderr or "").strip()[:300], False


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
        return ["Checkov output is not a JSON object"]
    errors: list[str] = []
    results = data.get("results")
    summary = data.get("summary")
    if not isinstance(results, dict) or not isinstance(results.get("failed_checks"), list):
        errors.append("Checkov JSON is incomplete: results.failed_checks missing")
    if not isinstance(summary, dict):
        errors.append("Checkov JSON is incomplete: summary missing")
    else:
        for key in ("passed", "failed", "skipped", "parsing_errors", "resource_count"):
            if key not in summary:
                errors.append(f"Checkov JSON summary missing {key}")
        if summary.get("parsing_errors"):
            errors.append("Checkov reported Terraform parsing errors")
    if isinstance(results, dict) and results.get("parsing_errors"):
        errors.append("Checkov reported Terraform parsing errors")
    return errors


def classify(returncode: int, data: dict | None, stderr: str, timed_out: bool) -> dict:
    """Classify one Checkov execution as findings, clean or error; errors never pass."""
    failed = failed_checks(data)
    result: dict = {
        "status": "error",
        "returncode": returncode,
        "timed_out": timed_out,
        "failed_checks": failed,
        "failed_ids": sorted({str(item.get("check_id")) for item in failed}),
        "resources": 0,
        "passed": 0,
        "skipped": 0,
        "error": None,
    }
    if timed_out:
        result["error"] = f"checkov timed out ({stderr or 'no stderr'})"
        return result
    problems = parse_errors(data)
    if problems:
        result["error"] = "; ".join(problems)
        return result
    summary = data["summary"]
    result["resources"] = int(summary.get("resource_count") or 0)
    result["passed"] = int(summary.get("passed") or 0)
    result["skipped"] = int(summary.get("skipped") or 0)
    if returncode not in (0, 1):
        result["error"] = f"unexpected checkov exit code {returncode}: {stderr}"
        return result
    if returncode == 0 and failed:
        result["error"] = "checkov exited 0 but reported failed checks"
        return result
    if returncode == 1 and not failed:
        result["error"] = f"checkov exited 1 without failed checks: {stderr}"
        return result
    result["status"] = "findings" if failed else "clean"
    return result


def fixture_case(name: str, is_unsafe: bool, expected_ids: list[str] | None, result: dict) -> dict:
    """Exact verdict for one control fixture: unexpected findings always fail."""
    if result["status"] == "error":
        return {"case": name, "expected": expected_ids or "clean", "actual": "error", "ok": False}
    actual = result["failed_ids"]
    if is_unsafe:
        expected = expected_ids or []
        ok = result["status"] == "findings" and actual == expected
    else:
        expected = "clean"
        ok = result["status"] == "clean"
    return {"case": name, "expected": expected, "actual": actual or "clean", "ok": ok}


def fixture_specs(cfg: dict) -> list[tuple[str, bool, list[str] | None]]:
    specs: list[tuple[str, bool, list[str] | None]] = []
    for item in cfg.get("unsafe_fixtures") or []:
        if isinstance(item, str):
            specs.append((item, True, LEGACY_FIXTURE_EXPECTED.get(item, [])))
        else:
            specs.append((str(item.get("file") or ""), True, sorted(str(x) for x in (item.get("expected_checks") or []))))
    for item in cfg.get("safe_fixtures") or []:
        name = item if isinstance(item, str) else str(item.get("file") or "")
        specs.append((name, False, None))
    return specs



def resolve_real_roots(repo: Path, cfg: dict) -> list[str]:
    """Declared real Terraform roots; transitional discovery for the base-branch policy shape."""
    declared = cfg.get("real_terraform_roots")
    if declared is not None:
        return [str(item) for item in declared]
    found: set[str] = set()
    for path in repo.rglob("*.tf"):
        rel = normalize_path(path.relative_to(repo).as_posix())
        if (
            rel.startswith(LEGACY_EXCLUDED_PREFIXES)
            or "/.terraform/" in f"/{rel}/"
            or "/bin/" in f"/{rel}/"
            or "/obj/" in f"/{rel}/"
        ):
            continue
        found.add(normalize_path(path.parent.relative_to(repo).as_posix()))
    return sorted(found)



def terraform_files(root: Path) -> list[Path]:
    files = []
    for path in root.rglob("*.tf"):
        rel = normalize_path(path.relative_to(root).as_posix())
        if rel.startswith(".terraform/") or "/.terraform/" in f"/{rel}/":
            continue
        files.append(path)
    return sorted(files)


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
    fixture_checks = list(cfg.get("fixture_checks") or cfg.get("checks") or [])
    findings: list[dict] = []
    blocking: list[str] = []
    errors: list[str] = []
    cases: list[dict] = []
    seen_finding_ids: set[str] = set()
    metadata: dict = {
        "fixture_checks": fixture_checks,
        "fixture_dir": str(cfg.get("fixtures_dir") or ".github/security/fixtures/terraform"),
        "real_terraform_roots": list(cfg.get("real_terraform_roots") or []),
        "real_terraform": {"status": "error", "roots": [], "resources": 0},
        "real_terraform_coverage": "error",
    }

    try:
        binary = find_checkov(args.checkov_bin)
        with tempfile.TemporaryDirectory(prefix="fleetsec-checkov-") as tmp_name:
            tmp = Path(tmp_name)
            fixtures_dir = security_dir / "fixtures/terraform"
            if not fixtures_dir.is_dir():
                fixtures_dir = repo / ".github/security/fixtures/terraform"

            # --- Control fixtures: exact expected check sets -----------------------------------
            for name, is_unsafe, expected_ids in fixture_specs(cfg):
                fixture = fixtures_dir / name
                if not fixture.is_file():
                    errors.append(f"missing Checkov fixture: {name}")
                    cases.append({"case": name, "expected": expected_ids, "actual": "missing", "ok": False})
                    continue
                code, data, stderr, timed_out = run_checkov(binary, repo, fixture, fixture_checks, tmp)
                result = classify(code, data, stderr, timed_out)
                case = fixture_case(name, is_unsafe, expected_ids, result)
                cases.append(case)
                if result["status"] == "error":
                    errors.append(f"Checkov error for fixture {name}: {result['error']}")
                elif not case["ok"]:
                    errors.append(f"Checkov fixture {name} expected {case['expected']} but got {case['actual']}")

            # --- Real Terraform roots: all checks, blocking, never deferred ---------------------
            roots = resolve_real_roots(repo, cfg)
            if not roots:
                errors.append("no real Terraform root declared or discovered")
            min_resources = int(cfg.get("min_real_resources") or 1)
            real_meta = {"status": "clean", "roots": [], "resources": 0, "passed": 0, "failed": 0, "skipped": 0}
            inline_skips: set[tuple[str, str]] = set()
            raw_runs: list[dict] = []
            for root_rel in roots:
                root = (repo / root_rel).resolve()
                if not root.is_dir():
                    errors.append(f"declared Terraform root does not exist: {root_rel}")
                    real_meta["status"] = "error"
                    continue
                if not terraform_files(root):
                    errors.append(f"declared Terraform root has no .tf files: {root_rel}")
                    real_meta["status"] = "error"
                    continue
                code, data, stderr, timed_out = run_checkov(binary, repo, root, None, tmp)
                result = classify(code, data, stderr, timed_out)
                real_meta["roots"].append(root_rel)
                raw_runs.append({"target": root_rel, "returncode": code, "raw": data})
                if result["status"] == "error":
                    errors.append(f"Checkov error for {root_rel}: {result['error']}")
                    real_meta["status"] = "error"
                    continue
                if result["resources"] < min_resources:
                    errors.append(f"Checkov evaluated {result['resources']} resources in {root_rel} (minimum {min_resources})")
                    real_meta["status"] = "error"
                    continue
                real_meta["resources"] += result["resources"]
                real_meta["passed"] += result["passed"]
                real_meta["failed"] += len(result["failed_ids"])
                real_meta["skipped"] += result["skipped"]
                results_obj = data.get("results") if isinstance(data, dict) else None
                for skipped in (results_obj or {}).get("skipped_checks") or []:
                    if isinstance(skipped, dict):
                        inline_skips.add(
                            (
                                str(skipped.get("check_id") or ""),
                                str(skipped.get("resource") or ""),
                            )
                        )
                if result["status"] == "findings":
                    real_meta["status"] = "findings"
                    for item in result["failed_checks"]:
                        check_id = str(item.get("check_id") or "unknown")
                        file_path = normalize_path(str(item.get("file_path") or "").lstrip("/"))
                        if file_path and not file_path.startswith(root_rel):
                            candidate = normalize_path(f"{root_rel}/{file_path}")
                            if (repo / candidate).is_file():
                                file_path = candidate
                        resource = str(item.get("resource") or "unknown")
                        finding = make_finding(
                            scanner="checkov",
                            rule=f"{check_id}:{resource}",
                            severity="HIGH",
                            path=file_path or root_rel,
                            line=(item.get("file_line_range") or [None])[0],
                            message=f"{check_id} failed for {resource}",
                            metadata={"root": root_rel, "check_id": check_id, "resource": resource},
                        )
                        if finding["id"] in seen_finding_ids:
                            continue
                        seen_finding_ids.add(finding["id"])
                        findings.append(finding)
                        blocking.append(finding["id"])
            real_meta["inline_skips"] = [
                {"check_id": check_id, "resource": resource} for check_id, resource in sorted(inline_skips)
            ]
            if raw_runs:
                (output_dir / "checkov-raw.json").write_text(
                    json.dumps({"runs": raw_runs}, ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
                )
            metadata["real_terraform"] = real_meta
            metadata["real_terraform_coverage"] = (
                f"scanned:{real_meta['resources']}" if real_meta["status"] != "error" else "error"
            )
    except Exception as exc:  # noqa: BLE001
        errors.append(f"checkov evaluation failed: {type(exc).__name__}: {str(exc)[:200]}")

    report = make_report(
        tool="checkov",
        tool_version=f"checkov-{cfg.get('version', 'unknown')}",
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
