#!/usr/bin/env python3
"""Validate the real Checkov result for the documented port-variable false-negative fixture.

The validating step receives Checkov's real process exit code and its complete stdout/stderr.
It requires complete valid JSON, a coherent summary with resource_count > 0, zero parsing
errors, real exit code 0 and zero findings. Any other result fails the job, and the evidence
JSON stores the real exit code plus the complete raw output.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import atomic_write_json  # noqa: E402

REQUIRED_SUMMARY_KEYS = ("passed", "failed", "skipped", "parsing_errors", "resource_count")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_result(returncode: int, raw_output: str, stderr: str = "") -> dict[str, Any]:
    errors: list[str] = []
    if not _is_int(returncode):
        errors.append(f"Checkov port-variable return code is not an integer: {returncode!r}")
    elif returncode != 0:
        errors.append(f"Checkov port-variable fixture exited with real code {returncode}; expected 0")

    data: Any = None
    try:
        data = json.loads(raw_output)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"Checkov port-variable output is not valid JSON: {type(exc).__name__}")
    if data is not None and not isinstance(data, dict):
        errors.append("Checkov port-variable JSON is not an object")
        data = {}
    if not isinstance(data, dict):
        data = {}

    results = data.get("results")
    failed_checks: list[Any] = []
    if not isinstance(results, dict):
        errors.append("Checkov JSON is incomplete: results object missing")
    else:
        raw_failed = results.get("failed_checks")
        if not isinstance(raw_failed, list):
            errors.append("Checkov JSON is incomplete: results.failed_checks missing")
        else:
            failed_checks = raw_failed
        if results.get("parsing_errors") not in (None, 0, []):
            errors.append("Checkov results reported parsing errors")

    summary = data.get("summary")
    if not isinstance(summary, dict):
        errors.append("Checkov JSON is incomplete: summary missing")
        summary = {}
    else:
        for key in REQUIRED_SUMMARY_KEYS:
            if key not in summary:
                errors.append(f"Checkov JSON summary missing {key}")
            elif not _is_int(summary[key]):
                errors.append(f"Checkov JSON summary {key} is not an integer")
        for key in ("passed", "skipped"):
            if _is_int(summary.get(key)) and summary[key] < 0:
                errors.append(f"Checkov JSON summary {key} must be non-negative")
        if _is_int(summary.get("parsing_errors")) and summary["parsing_errors"] != 0:
            errors.append("Checkov summary reported parsing errors")
        resource_count = summary.get("resource_count")
        if _is_int(resource_count) and resource_count <= 0:
            errors.append(f"Checkov summary resource_count must be > 0, got {resource_count}")
        failed_count = summary.get("failed")
        if _is_int(failed_count):
            if failed_count != len(failed_checks):
                errors.append(
                    f"Checkov summary failed={failed_count} is inconsistent with "
                    f"failed_checks={len(failed_checks)}"
                )
            if failed_count != 0:
                errors.append(f"Checkov summary failed must be 0, got {failed_count}")

    failed_ids: list[str] = []
    for item in failed_checks:
        if not isinstance(item, dict):
            errors.append("Checkov failed_checks contains a non-object entry")
            continue
        failed_ids.append(str(item.get("check_id") or "unknown"))
    failed_ids = sorted(set(failed_ids))
    if failed_checks or failed_ids:
        errors.append(f"Checkov port-variable fixture reported failed checks: {failed_ids}")

    return {
        "returncode": returncode,
        "failed_checks": failed_ids,
        "summary": summary,
        "raw_output": raw_output,
        "stderr": stderr,
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", required=True)
    parser.add_argument("--returncode", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--stderr", default=None)
    args = parser.parse_args()

    raw_path = Path(args.raw)
    stderr_path = Path(args.stderr) if args.stderr else None
    stderr = stderr_path.read_text(encoding="utf-8") if stderr_path and stderr_path.is_file() else ""
    raw_output = raw_path.read_text(encoding="utf-8") if raw_path.is_file() else ""
    try:
        returncode = int(args.returncode)
    except ValueError:
        returncode = -1
    evidence = validate_result(returncode, raw_output, stderr)
    if not raw_path.is_file():
        evidence["errors"].append(f"Checkov port-variable raw output file is missing: {args.raw}")
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(output_path, evidence)
    if evidence["errors"]:
        for error in evidence["errors"]:
            print(f"checkov port-variable validation error: {error}", file=sys.stderr)
        return 1
    print(
        "checkov port-variable fixture valid: real return code 0, "
        f"resource_count={evidence['summary'].get('resource_count')}, failed_checks=0"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
