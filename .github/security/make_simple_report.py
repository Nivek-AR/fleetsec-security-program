#!/usr/bin/env python3
"""Record a sanitized completion report for build/test or other structural jobs."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import atomic_write_json, make_report  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", required=True)
    parser.add_argument("--version", default="unknown")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--ok", action="store_true")
    parser.add_argument("--detail", action="append", default=[])
    args = parser.parse_args()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    errors = [] if args.ok else [f"{args.tool} job reported failure"]
    report = make_report(
        tool=args.tool,
        tool_version=args.version,
        commit=args.commit,
        findings=[],
        blocking=[],
        complete=bool(args.ok),
        errors=errors,
        metadata={"details": args.detail},
    )
    atomic_write_json(output_dir / "report.json", report)
    return 0 if args.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
