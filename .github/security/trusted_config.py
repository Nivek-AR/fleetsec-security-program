#!/usr/bin/env python3
"""Export trusted security configuration from the base branch (or bootstrap from PR head)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

TRUSTED_PATHS = [
    ".github/security",
    ".github/ci",
    ".gitleaks.toml",
    ".github/CODEOWNERS",
    "docs/openapi/fleetsec-openapi-v1.yaml",
]


def git(repo: Path, *args: str) -> bytes:
    proc = subprocess.run(["git", *args], cwd=repo, capture_output=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode("utf-8", "replace")[:300])
    return proc.stdout


def has_path(repo: Path, ref: str, path: str) -> bool:
    proc = subprocess.run(
        ["git", "cat-file", "-e", f"{ref}:{path}"],
        cwd=repo,
        capture_output=True,
        timeout=60,
    )
    return proc.returncode == 0


def extract_from_ref(repo: Path, ref: str, dest: Path) -> list[str]:
    files: list[str] = []
    for path in TRUSTED_PATHS:
        listing = subprocess.run(
            ["git", "ls-tree", "-r", "--name-only", ref, "--", path],
            cwd=repo,
            capture_output=True,
            timeout=60,
        )
        if listing.returncode != 0:
            continue
        for item in listing.stdout.decode("utf-8", "replace").splitlines():
            item = item.strip()
            if not item or "/__pycache__/" in f"/{item}/" or item.endswith(".pyc"):
                continue
            target = dest / item
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(git(repo, "show", f"{ref}:{item}"))
            files.append(item)
    return files


def copy_from_worktree(repo: Path, dest: Path) -> list[str]:
    files: list[str] = []
    for rel in TRUSTED_PATHS:
        source = repo / rel
        if source.is_file():
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            files.append(rel)
        elif source.is_dir():
            for item in sorted(source.rglob("*")):
                if not item.is_file():
                    continue
                rel_file = item.relative_to(repo).as_posix()
                if "/__pycache__/" in f"/{rel_file}/" or rel_file.endswith(".pyc"):
                    continue
                target = dest / rel_file
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(item, target)
                files.append(rel_file)
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--dest", default=".security-config")
    args = parser.parse_args()
    repo = Path(args.repo_root).resolve()
    dest = Path(args.dest)
    if not dest.is_absolute():
        dest = (repo / dest).resolve()
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)

    event = os.environ.get("GITHUB_EVENT_NAME", "local")
    base_sha = os.environ.get("BASE_SHA") or os.environ.get("GITHUB_BASE_SHA") or ""
    source = "head"
    if event == "pull_request":
        if base_sha and not has_path(repo, base_sha, "."):
            subprocess.run(["git", "fetch", "--no-tags", "origin", base_sha], cwd=repo, capture_output=True, timeout=120)
        if base_sha and has_path(repo, base_sha, ".github/security/policy.json"):
            files = extract_from_ref(repo, base_sha, dest)
            source = f"base:{base_sha}"
        else:
            files = copy_from_worktree(repo, dest)
            source = "bootstrap-pr"
            print(
                "NOTICE: base branch has no .github/security/policy.json yet (block-3 bootstrap); "
                "using PR-head security configuration for this run.",
                file=sys.stderr,
            )
    else:
        head = os.environ.get("GITHUB_SHA", "")
        if head and has_path(repo, head, ".github/security/policy.json"):
            files = extract_from_ref(repo, head, dest)
            source = f"commit:{head}"
        else:
            files = copy_from_worktree(repo, dest)
            source = "worktree"
    (dest / "config_source.txt").write_text(source + "\n", encoding="utf-8")
    trusted_ref = source.startswith("base:") or source.startswith("commit:")
    base_gate_policy = dest / ".github/security/gate_policy.py"
    head_gate_policy = repo / ".github/security/gate_policy.py"
    if trusted_ref and base_gate_policy.is_file():
        gate_policy_selection = {
            "script": ".security-config/.github/security/gate_policy.py",
            "gate_policy_source": "base",
        }
    elif head_gate_policy.is_file():
        gate_policy_selection = {
            "script": ".github/security/gate_policy.py",
            "gate_policy_source": "head-bootstrap",
        }
    else:
        gate_policy_selection = {
            "script": "",
            "gate_policy_source": "missing",
        }
    (dest / "gate_policy_selection.json").write_text(
        json.dumps(gate_policy_selection, sort_keys=True) + "\n", encoding="utf-8"
    )
    if not (dest / ".github/security/policy.json").is_file():
        print("ERROR: trusted config missing .github/security/policy.json", file=sys.stderr)
        return 1
    print(f"trusted config source={source} files={len(files)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
