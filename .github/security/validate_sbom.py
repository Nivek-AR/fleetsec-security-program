#!/usr/bin/env python3
"""Validate CycloneDX SBOM inventory against lockfiles and dependency graph integrity."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, make_report, normalize_path  # noqa: E402

EXCLUDED_PREFIXES = (
    "local/",
    "Prueba/",
    ".git/",
    ".security-config/",
    "bin/",
    "obj/",
)


def find_lockfiles(repo: Path) -> list[Path]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z", "--", "*packages.lock.json"],
        capture_output=True,
        timeout=60,
    )
    if proc.returncode == 0:
        files = []
        for raw in proc.stdout.split(b"\0"):
            if not raw:
                continue
            rel = normalize_path(raw.decode("utf-8", "replace"))
            if rel.endswith("packages.lock.json"):
                files.append(repo / rel)
        return sorted(files)
    files = []
    for path in sorted(repo.rglob("packages.lock.json")):
        rel = normalize_path(path.relative_to(repo).as_posix())
        if any(rel.startswith(prefix) or f"/{prefix}" in f"/{rel}" for prefix in EXCLUDED_PREFIXES):
            continue
        files.append(path)
    return files


def lockfile_packages(repo: Path) -> tuple[set[tuple[str, str]], int]:
    packages: set[tuple[str, str]] = set()
    files = find_lockfiles(repo)
    for lockfile in files:
        data = json.loads(lockfile.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise PipelineError(f"invalid packages.lock.json: {lockfile.name}")
        dependencies = data.get("dependencies")
        if not isinstance(dependencies, dict):
            continue
        for framework_packages in dependencies.values():
            if not isinstance(framework_packages, dict):
                continue
            for name, info in framework_packages.items():
                if not isinstance(info, dict):
                    continue
                resolved = info.get("resolved")
                if not isinstance(resolved, str) or not resolved.strip():
                    continue
                if str(info.get("type") or "").lower() == "project":
                    continue
                packages.add((str(name), resolved))
    return packages, len(files)


def validate_sbom(sbom_path: Path, repo: Path, commit: str, tool_exit_code: int) -> dict:
    errors: list[str] = []
    metadata: dict = {"tool_exit_code": int(tool_exit_code)}
    raw_bytes = b""
    if tool_exit_code != 0:
        errors.append(f"trivy SBOM generation exited with code {tool_exit_code}")
    try:
        if not sbom_path.is_file():
            raise PipelineError("SBOM file missing")
        raw_bytes = sbom_path.read_bytes()
        if len(raw_bytes) > 50 * 1024 * 1024:
            raise PipelineError("SBOM file exceeds size limit")
        metadata["sbom_sha256"] = hashlib.sha256(raw_bytes).hexdigest()
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            raise PipelineError("SBOM is not a JSON object")
        if data.get("bomFormat") != "CycloneDX":
            errors.append("SBOM bomFormat is not CycloneDX")
        if not str(data.get("specVersion") or "").startswith("1."):
            errors.append("SBOM specVersion missing")
        components = data.get("components")
        dependencies = data.get("dependencies")
        if not isinstance(components, list) or not components:
            errors.append("SBOM components inventory is empty")
            components = []
        if not isinstance(dependencies, list) or not dependencies:
            errors.append("SBOM dependencies graph is empty (relations filtered)")
            dependencies = []
        library_components = [c for c in components if isinstance(c, dict) and str(c.get("type") or "").lower() == "library"]
        metadata.update(
            {
                "bom_format": data.get("bomFormat"),
                "spec_version": data.get("specVersion"),
                "components": len(components),
                "components_with_purl": len([c for c in components if isinstance(c, dict) and c.get("purl")]),
                "library_components": len(library_components),
                "dependencies": len(dependencies),
                "relations_unfiltered": bool(dependencies),
            }
        )
        if len(components) < 1:
            errors.append("SBOM has no components")
        if len(dependencies) < 1:
            errors.append("SBOM has no dependency relations")

        lock_packages, lock_count = lockfile_packages(repo)
        metadata["lockfiles"] = lock_count
        metadata["locked_packages"] = len(lock_packages)
        if lock_count < 1:
            errors.append("no packages.lock.json files found for SBOM inventory validation")
        sbom_packages: set[tuple[str, str]] = set()
        for component in library_components:
            name = str(component.get("name") or "")
            version = str(component.get("version") or "")
            if not name or not version:
                errors.append("SBOM library component missing name or version")
                continue
            if not component.get("purl"):
                errors.append(f"SBOM library component missing purl: {name}")
            sbom_packages.add((name, version))
        missing = sorted(lock_packages - sbom_packages)
        extra = sorted(sbom_packages - lock_packages)
        metadata["sbom_packages"] = len(sbom_packages)
        metadata["missing_lock_packages"] = len(missing)
        metadata["extra_sbom_packages"] = len(extra)
        if missing:
            errors.append(f"SBOM missing locked packages: {len(missing)}")
        if extra:
            errors.append(f"SBOM has packages not in lockfiles: {len(extra)}")
        if lock_packages and sbom_packages != lock_packages:
            errors.append("SBOM inventory does not match packages.lock.json")

        component_refs: list[str] = []
        for component in components:
            if not isinstance(component, dict):
                errors.append("SBOM component is not an object")
                continue
            ref = component.get("bom-ref")
            if not isinstance(ref, str) or not ref.strip():
                errors.append("SBOM component missing bom-ref")
                continue
            component_refs.append(ref)
        if len(component_refs) != len(set(component_refs)):
            errors.append("SBOM duplicate component bom-ref")
        metadata_component = (data.get("metadata") or {}).get("component") if isinstance(data.get("metadata"), dict) else None
        root_ref = metadata_component.get("bom-ref") if isinstance(metadata_component, dict) else None
        all_refs = set(component_refs)
        if isinstance(root_ref, str) and root_ref.strip():
            all_refs.add(root_ref)
        else:
            errors.append("SBOM root component bom-ref missing")

        dep_map: dict[str, list[str]] = {}
        for dependency in dependencies:
            if not isinstance(dependency, dict):
                errors.append("SBOM dependency entry is not an object")
                continue
            ref = dependency.get("ref")
            if not isinstance(ref, str) or not ref.strip():
                errors.append("SBOM dependency entry missing ref")
                continue
            if ref in dep_map:
                errors.append(f"SBOM duplicate dependency ref: {ref}")
                continue
            depends_on = dependency.get("dependsOn", [])
            if not isinstance(depends_on, list) or not all(isinstance(x, str) and x.strip() for x in depends_on):
                errors.append(f"SBOM invalid dependsOn for ref: {ref}")
                depends_on = []
            dep_map[ref] = list(depends_on)
        missing_nodes = sorted(all_refs - set(dep_map))
        extra_nodes = sorted(set(dep_map) - all_refs)
        if missing_nodes:
            errors.append(f"SBOM dependency graph missing component nodes: {len(missing_nodes)}")
        if extra_nodes:
            errors.append(f"SBOM dependency graph has unknown nodes: {len(extra_nodes)}")
        dangling = sorted({target for targets in dep_map.values() for target in targets if target not in all_refs})
        if dangling:
            errors.append(f"SBOM dependency graph has dangling references: {len(dangling)}")
        self_refs = sorted({ref for ref, targets in dep_map.items() if ref in targets})
        if self_refs:
            errors.append(f"SBOM dependency graph has self references: {len(self_refs)}")
        if isinstance(root_ref, str) and root_ref in dep_map:
            reachable: set[str] = set()
            stack = [root_ref]
            while stack:
                node = stack.pop()
                if node in reachable:
                    continue
                reachable.add(node)
                stack.extend(dep_map.get(node, []))
            unreachable = sorted(set(dep_map) - reachable)
            if unreachable:
                errors.append(f"SBOM dependency graph has unreachable nodes: {len(unreachable)}")
        else:
            errors.append("SBOM dependency graph does not include root component")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"SBOM validation failed: {type(exc).__name__}: {str(exc)[:200]}")
    metadata["tool_status"] = "failed" if tool_exit_code != 0 or errors else "ok_no_blocking"
    return make_report(
        tool="sbom",
        tool_version="cyclonedx",
        commit=commit,
        findings=[],
        blocking=[],
        complete=not errors,
        errors=errors,
        metadata=metadata,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tool-exit-code", required=True, type=int)
    parser.add_argument("--repo-root", default=".")
    args = parser.parse_args()
    repo = Path(args.repo_root).resolve()
    sbom_path = Path(args.sbom)
    if not sbom_path.is_absolute():
        sbom_path = repo / sbom_path
    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = repo / output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    report = validate_sbom(sbom_path, repo, args.commit, args.tool_exit_code)
    atomic_write_json(output_dir / "report.json", report)
    print(
        f"sbom components={report['metadata'].get('components')} dependencies={report['metadata'].get('dependencies')} "
        f"locked={report['metadata'].get('locked_packages')} complete={report['complete']}"
    )
    return 1 if not report["complete"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
