#!/usr/bin/env python3
"""Writes the synthetic V-10 literal into a non-allowed path for the Gitleaks allowlist path test.
Never prints the value; the probe lives under local/tmp (ignored by git)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
source = (ROOT / "src" / "FleetSec.Api.Vulnerable" / "FleetPay.cs").read_text(encoding="utf-8")
match = re.search(r"fpk_live_[0-9a-f]{32}", source)
if not match:
    raise SystemExit("synthetic literal not found in vulnerable source")
probe_dir = ROOT / "local" / "tmp" / "gitleaks-same-value"
probe_dir.mkdir(parents=True, exist_ok=True)
(probe_dir / "FleetPay.cs").write_text(
    'namespace Probe; internal static class FleetPay { public const string ApiKey = "' + match.group(0) + '"; }\n',
    encoding="utf-8",
)
print("wrote gitleaks path probe outside the allowlisted source path")
