#!/usr/bin/env python3
"""Recursive Python static analysis for security tooling, scripts and PoC code."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_policy, make_finding, make_report, normalize_path  # noqa: E402

TARGET_DIRS = (".github/security", "scripts", "poc")
RUFF_RULES = "F401,F821,F822,F823,F841"


def _python_files(repo: Path, relative_dir: str) -> list[Path]:
    base = repo / relative_dir
    if not base.is_dir():
        return []
    files = []
    for path in sorted(base.rglob("*.py")):
        rel = normalize_path(path.relative_to(repo).as_posix())
        if "/__pycache__/" in f"/{rel}/":
            continue
        files.append(path)
    return files


def _resolve_ruff(preferred: str | None) -> str:
    candidate = preferred or os.environ.get("RUFF_BIN", "ruff")
    resolved = shutil.which(candidate)
    if resolved:
        return resolved
    path = Path(candidate)
    if path.is_file():
        return str(path.resolve())
    adjacent = Path(sys.executable).with_name("ruff.exe" if os.name == "nt" else "ruff")
    if adjacent.is_file():
        return str(adjacent.resolve())
    raise PipelineError("ruff binary not found")


def _ruff_findings(ruff_bin: str, repo: Path, targets: list[Path]) -> tuple[list[dict], list[str]]:
    if not targets:
        return [], []
    command = [
        ruff_bin,
        "check",
        "--no-cache",
        "--select",
        RUFF_RULES,
        "--output-format",
        "json",
        *[str(path) for path in targets],
    ]
    proc = subprocess.run(command, cwd=repo, capture_output=True, text=True, timeout=120)
    if proc.returncode == 0:
        return [], []
    if proc.returncode != 1:
        return [], [f"ruff exited with code {proc.returncode}: {proc.stderr.strip()[:200]}"]
    try:
        parsed = json.loads(proc.stdout or "[]")
    except Exception as exc:  # noqa: BLE001
        return [], [f"ruff returned invalid JSON: {type(exc).__name__}"]
    if not isinstance(parsed, list):
        return [], ["ruff JSON output is not a list"]
    results = []
    for item in parsed:
        if not isinstance(item, dict):
            continue
        filename = str(item.get("filename") or "")
        try:
            rel = normalize_path(Path(filename).resolve().relative_to(repo.resolve()).as_posix())
        except Exception:  # noqa: BLE001
            rel = normalize_path(filename)
        location = item.get("location") if isinstance(item.get("location"), dict) else {}
        row = location.get("row") if isinstance(location.get("row"), int) else 1
        column = location.get("column") if isinstance(location.get("column"), int) else 0
        code = str(item.get("code") or "ruff")
        message = str(item.get("message") or "ruff finding")
        results.append({"path": rel, "line": row, "column": column, "code": code, "message": message})
    return results, []


def _syntax_errors(repo: Path, files: list[Path]) -> list[dict]:
    problems = []
    for path in files:
        rel = normalize_path(path.relative_to(repo).as_posix())
        try:
            source = path.read_text(encoding="utf-8")
            compile(source, rel, "exec")
        except SyntaxError as exc:
            problems.append(
                {
                    "path": rel,
                    "line": int(exc.lineno or 1),
                    "message": f"SyntaxError: {exc.msg}",
                }
            )
        except Exception as exc:  # noqa: BLE001
            problems.append({"path": rel, "line": 1, "message": f"read/compile failed: {type(exc).__name__}"})
    return problems


def _import_security_modules(repo: Path, security_dir: Path) -> list[dict]:
    problems = []
    sys.path.insert(0, str(security_dir))
    files = _python_files(repo, normalize_path(security_dir.relative_to(repo).as_posix()))
    for index, path in enumerate(files):
        rel = normalize_path(path.relative_to(repo).as_posix())
        safe_name = re.sub(r"[^A-Za-z0-9_]", "_", rel.removesuffix(".py"))
        module_name = f"_fleetsec_static_{index}_{safe_name}"
        try:
            spec = importlib.util.spec_from_file_location(module_name, path)
            if spec is None or spec.loader is None:
                raise PipelineError("module spec unavailable")
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)
        except (Exception, SystemExit) as exc:  # noqa: BLE001
            sys.modules.pop(module_name, None)
            problems.append(
                {
                    "path": rel,
                    "line": 1,
                    "message": f"import failed: {type(exc).__name__}: {str(exc)[:180]}",
                }
            )
    return problems


def evaluate(repo: Path, security_dir: Path, ruff_bin: str | None = None) -> dict:
    policy = load_policy(security_dir)
    del policy
    files: list[Path] = []
    for relative_dir in TARGET_DIRS:
        files.extend(_python_files(repo, relative_dir))
    findings: list[dict] = []
    blocking: list[str] = []
    errors: list[str] = []

    def add_problem(path: str, line: int, rule: str, message: str) -> None:
        finding = make_finding(
            scanner="python-static",
            rule=rule,
            severity="HIGH",
            path=path,
            line=line,
            message=message,
        )
        findings.append(finding)
        blocking.append(finding["id"])

    syntax_problems = _syntax_errors(repo, files)
    for item in syntax_problems:
        add_problem(item["path"], int(item["line"]), f"syntax:{item['line']}", item["message"])
    try:
        resolved_ruff = _resolve_ruff(ruff_bin)
        ruff_findings, ruff_errors = _ruff_findings(resolved_ruff, repo, files)
        errors.extend(ruff_errors)
        for item in ruff_findings:
            add_problem(item["path"], int(item["line"]), f"{item['code']}:{item['line']}:{item['column']}", item["message"])
    except Exception as exc:  # noqa: BLE001
        errors.append(f"ruff execution failed: {type(exc).__name__}")
    import_problems = _import_security_modules(repo, security_dir)
    for item in import_problems:
        add_problem(item["path"], int(item["line"]), "import", item["message"])

    metadata = {
        "targets": list(TARGET_DIRS),
        "files_checked": len(files),
        "syntax_errors": len(syntax_problems),
        "ruff_findings": len(findings) - len(syntax_problems) - len(import_problems),
        "import_errors": len(import_problems),
        "ruff_rules": RUFF_RULES.split(","),
    }
    return make_report(
        tool="python-static",
        tool_version="ruff-0.17.8+python-3.12",
        commit="",
        findings=findings,
        blocking=blocking,
        complete=not errors,
        errors=errors,
        metadata=metadata,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", required=True)
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--ruff-bin", default=None)
    args = parser.parse_args()
    repo = Path(args.repo_root).resolve()
    security_dir = Path(args.security_dir)
    if not security_dir.is_absolute():
        security_dir = (repo / security_dir).resolve()
    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = (repo / output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        report = evaluate(repo, security_dir, args.ruff_bin)
        report["commit"] = args.commit
    except Exception as exc:  # noqa: BLE001
        report = make_report(
            tool="python-static",
            tool_version="ruff-0.17.8+python-3.12",
            commit=args.commit,
            findings=[],
            blocking=[],
            complete=False,
            errors=[f"python static analysis failed: {type(exc).__name__}: {str(exc)[:200]}"],
        )
    atomic_write_json(output_dir / "report.json", report)
    print(
        f"python-static files={report['metadata'].get('files_checked', 0)} "
        f"findings={len(report['findings'])} blocking={len(set(report['blocking']))} complete={report['complete']}"
    )
    return 1 if report["blocking"] or not report["complete"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
