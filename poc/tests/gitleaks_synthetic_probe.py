#!/usr/bin/env python3
"""Gitleaks negative probes with synthetic values generated at run time.

Each run creates a random value for one supported kind, writes a probe file under
local/tmp/gitleaks-synthetic/ (git-ignored), invokes the configured Gitleaks binary with
the repository .gitleaks.toml and --redact, and asserts that the synthetic value was
detected without appearing in the captured output.

Exit codes for the evidence runner:
  1  expected negative probe: Gitleaks detected the synthetic value and redacted it
  2  unexpected failure or secret leakage (never prints the synthetic value)
"""

from __future__ import annotations

import argparse
import secrets
import shutil
import string
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROBE_RELATIVE_DIR = Path("local") / "tmp" / "gitleaks-synthetic"
KINDS = ("aws-key", "jwt", "db-password")

_AWS_BASE32 = string.ascii_uppercase + "234567"
_ALNUM = string.ascii_letters + string.digits
_BASE64URL = _ALNUM + "-_"


class SecretLeakError(RuntimeError):
    """Raised when captured probe output contains the generated synthetic value."""


def _random_token(length: int, alphabet: str) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(length))


def generate_value(kind: str) -> str:
    """Return a fresh synthetic value for the requested probe kind."""
    if kind == "aws-key":
        return "AKIA" + _random_token(16, _AWS_BASE32)
    if kind == "jwt":
        header = "eyJ" + _random_token(30, _BASE64URL)
        payload = "eyJ" + _random_token(40, _BASE64URL)
        signature = _random_token(43, _BASE64URL)
        return f"{header}.{payload}.{signature}"
    if kind == "db-password":
        return _random_token(32, _ALNUM)
    raise ValueError(f"unsupported probe kind: {kind}")


def probe_content(kind: str, value: str) -> str:
    """Return the probe file content that should trigger the Gitleaks rule."""
    if kind == "aws-key":
        return f'public const string AwsAccessKeyId = "{value}";\n'
    if kind == "jwt":
        return f'public const string JwtToken = "{value}";\n'
    if kind == "db-password":
        return f'public const string db_password = "{value}";\n'
    raise ValueError(f"unsupported probe kind: {kind}")


def probe_dir(root: Path, kind: str) -> Path:
    return root / PROBE_RELATIVE_DIR / kind


def write_probe(root: Path, kind: str, value: str) -> Path:
    """Write the synthetic probe under local/tmp/gitleaks-synthetic/ and return its path."""
    directory = probe_dir(root, kind)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "Probe.cs"
    path.write_text(probe_content(kind, value), encoding="utf-8")
    return path


def sanitize_output(output: str, secret: str) -> str:
    """Return output only when it does not contain the synthetic secret; otherwise raise."""
    if not secret:
        raise ValueError("synthetic secret must not be empty")
    if secret in output:
        raise SecretLeakError("captured Gitleaks output contained the synthetic value")
    return output


def resolve_gitleaks(root: Path, preferred: str | None) -> str:
    candidate = preferred or "local/tools/gitleaks.exe"
    path = Path(candidate)
    if path.is_absolute():
        if path.is_file():
            return str(path)
        raise FileNotFoundError(f"gitleaks binary not found: {candidate}")
    rooted = root / path
    if rooted.is_file():
        return str(rooted)
    found = shutil.which(candidate)
    if found:
        return found
    raise FileNotFoundError(f"gitleaks binary not found: {candidate}")


def run_probe(root: Path, kind: str, gitleaks: str | None) -> int:
    value = generate_value(kind)
    probe = write_probe(root, kind, value)
    binary = resolve_gitleaks(root, gitleaks)
    target = probe.parent.relative_to(root).as_posix()
    command = [
        binary,
        "dir",
        target,
        "--config",
        ".gitleaks.toml",
        "--no-banner",
        "--redact",
        "--verbose",
        "--log-level",
        "error",
    ]
    try:
        proc = subprocess.run(
            command,
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: synthetic probe could not run gitleaks ({type(exc).__name__})", file=sys.stderr)
        return 2
    combined = (proc.stdout or "") + (proc.stderr or "")
    try:
        clean = sanitize_output(combined, value)
    except SecretLeakError:
        print("ERROR: gitleaks output leaked the synthetic value; refusing to print it", file=sys.stderr)
        return 2
    if proc.returncode != 1 or "Finding:" not in clean:
        print(f"ERROR: gitleaks did not report the expected detection (exit {proc.returncode})", file=sys.stderr)
        if clean:
            print(clean, end="" if clean.endswith("\n") else "\n")
        return 2
    print(clean, end="" if clean.endswith("\n") else "\n")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", required=True, choices=KINDS)
    parser.add_argument("--gitleaks", default=None, help="path to the Gitleaks binary")
    args = parser.parse_args(argv)
    try:
        return run_probe(ROOT, args.kind, args.gitleaks)
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: synthetic Gitleaks probe failed ({type(exc).__name__})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
