#!/usr/bin/env python3
"""Validate the CycloneDX SBOM artifact contains a complete component/dependency inventory."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_json, make_report  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    errors: list[str] = []
    metadata: dict = {}
    try:
        data = load_json(Path(args.sbom), max_bytes=50 * 1024 * 1024)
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
        library_components = [c for c in components if isinstance(c, dict) and c.get("purl")]
        metadata = {
            "bom_format": data.get("bomFormat"),
            "spec_version": data.get("specVersion"),
            "components": len(components),
            "components_with_purl": len(library_components),
            "dependencies": len(dependencies),
            "relations_unfiltered": bool(dependencies),
        }
        if len(components) < 1:
            errors.append("SBOM has no components")
        if len(dependencies) < 1:
            errors.append("SBOM has no dependency relations")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"SBOM validation failed: {type(exc).__name__}: {str(exc)[:200]}")
    report = make_report(
        tool="sbom",
        tool_version="cyclonedx",
        commit=args.commit,
        findings=[],
        blocking=[],
        complete=not errors,
        errors=errors,
        metadata=metadata,
    )
    atomic_write_json(output_dir / "report.json", report)
    print(f"sbom components={metadata.get('components')} dependencies={metadata.get('dependencies')} complete={not errors}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
