#!/usr/bin/env python3
"""Reject :latest, unpinned external container images and unpinned GitHub Actions."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_json, load_policy, make_finding, make_report, normalize_path  # noqa: E402

DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
ACTION_SHA_RE = re.compile(r"@[0-9a-f]{40}$")
FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
IMAGE_RE = re.compile(r"^\s*image:\s*[\"']?([^\s\"'#]+)")


def check_image_ref(ref: str) -> str | None:
    if not ref:
        return "empty image reference"
    if ":latest" in ref.lower():
        return "image uses :latest"
    if not DIGEST_RE.search(ref):
        return "external image is not pinned by sha256 digest"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--repo-root", default=".")
    args = parser.parse_args()

    repo = Path(args.repo_root).resolve()
    security_dir = Path(args.security_dir)
    if not security_dir.is_absolute():
        security_dir = (repo / security_dir).resolve()
    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = (repo / output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    load_policy(security_dir)
    findings: list[dict] = []
    blocking: list[str] = []
    errors: list[str] = []
    checked = 0

    def record(file_rel: str, line: int, message: str) -> None:
        nonlocal checked
        checked += 1
        finding = make_finding(
            scanner="image-pin",
            rule="unpinned-image-or-action",
            severity="HIGH",
            path=f"{file_rel}:{line}",
            line=line,
            message=message,
        )
        findings.append(finding)
        blocking.append(finding["id"])

    try:
        images_json = security_dir / "container-images.json"
        data = load_json(images_json)
        if not isinstance(data, dict) or not isinstance(data.get("images"), dict) or not data["images"]:
            raise PipelineError("container-images.json missing images map")
        for key, ref in sorted(data["images"].items()):
            checked += 1
            problem = check_image_ref(str(ref))
            if problem:
                record(f".github/security/container-images.json ({key})", 1, problem)

        for dockerfile in sorted((repo / "docker").glob("Dockerfile*")):
            rel = normalize_path(dockerfile.relative_to(repo))
            stages: set[str] = set()
            for lineno, line in enumerate(dockerfile.read_text(encoding="utf-8").splitlines(), start=1):
                match = FROM_RE.match(line)
                if not match:
                    continue
                ref, alias = match.group(1), match.group(2)
                if ref.lower() in stages:
                    if alias:
                        stages.add(alias.lower())
                    continue
                checked += 1
                problem = check_image_ref(ref)
                if problem:
                    record(rel, lineno, problem)
                if alias:
                    stages.add(alias.lower())

        compose = repo / "compose.yaml"
        if compose.is_file():
            for lineno, line in enumerate(compose.read_text(encoding="utf-8").splitlines(), start=1):
                match = IMAGE_RE.match(line)
                if match:
                    checked += 1
                    problem = check_image_ref(match.group(1))
                    if problem:
                        record("compose.yaml", lineno, problem)

        workflows = sorted((repo / ".github/workflows").glob("*.yml"))
        for workflow in workflows:
            rel = normalize_path(workflow.relative_to(repo))
            for lineno, line in enumerate(workflow.read_text(encoding="utf-8").splitlines(), start=1):
                match = USES_RE.match(line)
                if not match:
                    continue
                uses = match.group(1).strip("\"'")
                if uses.startswith("./"):
                    continue
                checked += 1
                if uses.startswith("docker://"):
                    ref = uses[len("docker://") :]
                    problem = check_image_ref(ref)
                    if problem:
                        record(rel, lineno, problem)
                    continue
                if not ACTION_SHA_RE.search(uses):
                    record(rel, lineno, f"action is not pinned by full commit SHA: {uses}")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"image pin evaluation failed: {type(exc).__name__}: {str(exc)[:200]}")

    report = make_report(
        tool="image-pin",
        tool_version="1.0.0",
        commit=args.commit,
        findings=findings,
        blocking=blocking,
        complete=not errors,
        errors=errors,
        metadata={"checked_references": checked, "rule": "external images require @sha256 digest; :latest rejected; actions require 40-char SHA"},
    )
    atomic_write_json(output_dir / "report.json", report)
    print(f"image-pin checked={checked} findings={len(findings)} blocking={len(set(blocking))} complete={not errors}")
    return 1 if blocking or errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
