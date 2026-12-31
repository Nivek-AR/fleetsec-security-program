#!/usr/bin/env python3
"""Reject :latest, unpinned external container images and unpinned GitHub Actions."""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_json, load_policy, make_finding, make_report, normalize_path  # noqa: E402

DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
ACTION_SHA_RE = re.compile(r"@[0-9a-f]{40}$")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:-|-)([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
DEFAULT_FIXTURE_PREFIXES = (".github/security/fixtures/", ".github/security/tests/fixtures/")


def check_image_ref(ref: str) -> str | None:
    if not ref:
        return "empty image reference"
    if ":latest" in ref.lower():
        return "image uses :latest"
    if not DIGEST_RE.search(ref):
        return "external image is not pinned by sha256 digest"
    return None


def _is_dockerfile(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].lower()
    return (
        name in ("dockerfile", "containerfile")
        or name.startswith("dockerfile.")
        or name.startswith("containerfile.")
        or name.endswith(".dockerfile")
        or name.endswith(".containerfile")
    )


def _is_yaml(path: str) -> bool:
    lower = path.lower()
    return lower.endswith(".yml") or lower.endswith(".yaml")


def tracked_files(repo: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z"],
        capture_output=True,
        timeout=60,
    )
    if proc.returncode != 0:
        raise PipelineError("unable to list Git tracked files")
    files = []
    for raw in proc.stdout.split(b"\0"):
        if not raw:
            continue
        files.append(normalize_path(raw.decode("utf-8", "replace")))
    return sorted(set(files))


def _expand_vars(value: str, args: dict[str, str]) -> tuple[str, bool]:
    unresolved = False

    def replace(match: re.Match) -> str:
        nonlocal unresolved
        name = match.group(1) or match.group(4) or ""
        op = match.group(2)
        default = match.group(3)
        if name in args and args[name] is not None:
            return args[name]
        if op == ":-" and default is not None:
            return default
        if op == "-" and default is not None:
            return args.get(name) if args.get(name) else default
        unresolved = True
        return match.group(0)

    expanded = VAR_RE.sub(replace, value)
    if "$" in expanded:
        unresolved = True
    return expanded, unresolved


def _logical_lines(text: str) -> list[tuple[int, str]]:
    result: list[tuple[int, str]] = []
    buffer = ""
    start_line = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()
        if not buffer:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            start_line = lineno
        else:
            if line.lstrip().startswith("#"):
                continue
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        buffer += line
        result.append((start_line, buffer.strip()))
        buffer = ""
    if buffer.strip():
        result.append((start_line, buffer.strip()))
    return result


def parse_dockerfile_refs(text: str) -> tuple[list[tuple[int, str, str | None, bool]], list[tuple[int, str]]]:
    """Return (line, ref, alias, is_internal) refs and (line, problem) parse problems."""
    refs: list[tuple[int, str, str | None, bool]] = []
    problems: list[tuple[int, str]] = []
    args: dict[str, str | None] = {}
    stages: list[str] = []
    seen_from = False
    for lineno, instruction in _logical_lines(text):
        parts = instruction.split()
        if not parts:
            continue
        keyword = parts[0].upper()
        if keyword == "ARG":
            if len(parts) < 2:
                continue
            assignment = parts[1]
            if "=" in assignment:
                name, value = assignment.split("=", 1)
            else:
                name, value = assignment, None
            if not seen_from:
                args[name] = value
            continue
        if keyword != "FROM":
            continue
        seen_from = True
        tokens = parts[1:]
        while tokens and tokens[0].startswith("--"):
            flag = tokens.pop(0)
            if flag == "--platform" and tokens:
                tokens.pop(0)
        if not tokens:
            problems.append((lineno, "FROM missing image reference"))
            continue
        raw_ref = tokens[0]
        alias = None
        if len(tokens) >= 3 and tokens[1].upper() == "AS":
            alias = tokens[2]
        ref, unresolved = _expand_vars(raw_ref, args)
        is_internal = False
        if unresolved:
            problems.append((lineno, f"unresolved ARG in FROM reference: {raw_ref}"))
        elif ref.lower() == "scratch":
            is_internal = True
        elif ref.lower() in stages:
            is_internal = True
        elif ref.isdigit() and int(ref) < len(stages):
            is_internal = True
        refs.append((lineno, ref, alias, is_internal))
        stage_name = alias if alias else ref
        stages.append(stage_name.lower())
    return refs, problems


def yaml_image_refs(text: str) -> list[tuple[int, str]]:
    import yaml

    root = yaml.compose(text)
    if root is None:
        return []
    found: list[tuple[int, str]] = []

    def walk(node) -> None:
        if isinstance(node, yaml.MappingNode):
            for key_node, value_node in node.value:
                if isinstance(key_node, yaml.ScalarNode) and str(key_node.value) == "image":
                    line = (value_node.start_mark.line + 1) if value_node is not None else (key_node.start_mark.line + 1)
                    if isinstance(value_node, yaml.ScalarNode):
                        found.append((line, str(value_node.value)))
                    else:
                        raise PipelineError("YAML image reference is not a scalar")
                walk(value_node)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value:
                walk(child)

    walk(root)
    return found


def evaluate(repo: Path, security_dir: Path, commit: str) -> dict:
    policy = load_policy(security_dir)
    fixture_prefixes = tuple(
        str(p) for p in (policy.get("image_pin") or {}).get("excluded_fixture_prefixes", DEFAULT_FIXTURE_PREFIXES)
    )
    findings: list[dict] = []
    blocking: list[str] = []
    errors: list[str] = []
    checked = 0

    def record(file_rel: str, line: int, message: str) -> None:
        finding = make_finding(
            scanner="image-pin",
            rule="unpinned-image-or-action",
            severity="HIGH",
            path=f"{file_rel}:{line}",
            line=line,
            message=message,
            discriminator=hashlib.sha256(message.encode("utf-8")).hexdigest()[:16],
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

        files = tracked_files(repo)
        for rel in files:
            if any(rel.startswith(prefix) for prefix in fixture_prefixes):
                continue
            path = repo / rel
            if _is_dockerfile(rel):
                refs, problems = parse_dockerfile_refs(path.read_text(encoding="utf-8"))
                for lineno, message in problems:
                    checked += 1
                    record(rel, lineno, message)
                for lineno, ref, _alias, is_internal in refs:
                    if is_internal:
                        continue
                    checked += 1
                    problem = check_image_ref(ref)
                    if problem:
                        record(rel, lineno, problem)
            elif _is_yaml(rel):
                try:
                    image_refs = yaml_image_refs(path.read_text(encoding="utf-8"))
                except PipelineError as exc:
                    errors.append(f"{rel}: {exc}")
                    continue
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{rel}: invalid YAML ({type(exc).__name__})")
                    continue
                for lineno, ref in image_refs:
                    checked += 1
                    problem = check_image_ref(ref)
                    if problem:
                        record(rel, lineno, problem)
                if rel.startswith(".github/workflows/"):
                    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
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

    return make_report(
        tool="image-pin",
        tool_version="1.1.0",
        commit=commit,
        findings=findings,
        blocking=blocking,
        complete=not errors,
        errors=errors,
        metadata={
            "checked_references": checked,
            "inventory": "git-ls-files tracked files (recursive Dockerfile/Containerfile/YAML; excludes declared fixtures)",
            "rule": "external images require @sha256 digest; :latest rejected; internal FROM stages ignored; actions require 40-char SHA",
        },
    )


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
    report = evaluate(repo, security_dir, args.commit)
    atomic_write_json(output_dir / "report.json", report)
    print(
        f"image-pin checked={report['metadata'].get('checked_references', 0)} "
        f"findings={len(report['findings'])} blocking={len(set(report['blocking']))} complete={report['complete']}"
    )
    return 1 if report["blocking"] or not report["complete"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
