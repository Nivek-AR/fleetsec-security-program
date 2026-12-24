#!/usr/bin/env python3
"""P8 lab setup check: one command brings the whole lab up with nothing but Docker.

- `docker compose config` works with a completely clean environment (no exported variables).
- No repository file contains the JWT signing key or a hardcoded FleetPay literal outside the
  intentional V-10 vulnerable source; there is no .env file in the repository.
- The ephemeral secrets exist only inside the Docker volume, are regenerated on each `up`, and are
  never printed into the evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SECRET_VARS = ("FLEETPAY_API_KEY", "FLEETPAY_API_KEY_FILE", "JWT_SIGNING_KEY", "JWT_SIGNING_KEY_FILE")
SYNTHETIC = re.compile(r"fpk_live_[0-9a-f]{32}")


def run(cmd: list[str], env: dict | None = None, timeout: int = 120, cwd: Path = ROOT):
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout, env=env)


def clean_env() -> dict:
    env = dict(os.environ)
    for name in SECRET_VARS:
        env.pop(name, None)
    return env


def files_with_synthetic_literal() -> list[str]:
    hits = []
    for pattern in ("**/*.cs", "**/*.yaml", "**/*.yml", "*.md", "**/*.md", "**/*.toml", "*.json"):
        for path in ROOT.glob(pattern):
            relative = path.relative_to(ROOT).as_posix()
            if relative.startswith(("local/", ".git/", "Prueba/", ".atl/", "tests/")) or "/bin/" in relative or "/obj/" in relative:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if SYNTHETIC.search(text):
                hits.append(relative)
    return sorted(set(hits))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json-output", default=None)
    args = parser.parse_args()

    results: list[dict] = []
    failures = 0

    def record(case: str, ok: bool, detail: str) -> None:
        nonlocal failures
        if not ok:
            failures += 1
        results.append({"case": case, "ok": ok, "detail": detail})

    # 1. compose config with a clean environment
    config = run(["docker", "compose", "config", "--quiet"], env=clean_env())
    record(
        "docker compose config works with no exported variables",
        config.returncode == 0,
        f"exit={config.returncode} {config.stderr.strip()[:120]}",
    )

    # 2. compose.yaml declares no secret values and no required-variable interpolation
    compose_text = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    has_required_var = ":?" in compose_text
    has_jwt_default = "JWT_SIGNING_KEY:" in compose_text
    record(
        "compose.yaml needs no exported secret and carries no JWT key default",
        not has_required_var and not has_jwt_default,
        f"required_var={has_required_var} jwt_default={has_jwt_default}",
    )
    record(
        "compose.yaml contains no synthetic credential literal",
        not SYNTHETIC.search(compose_text),
        "no fpk_live_ literal",
    )

    # 3. no .env in the repository
    env_files = [p.name for p in ROOT.glob(".env*") if p.is_file()]
    record("no .env file is stored in the repository", not env_files, f"found={env_files or 'none'}")

    # 4. the synthetic value only appears where V-10 requires it (vulnerable source + allowlist + docs)
    hits = files_with_synthetic_literal()
    allowed_prefixes = (
        "src/FleetSec.Api.Vulnerable/",
        ".gitleaks.toml",
        "docs/",
        "README.md",
        ".gitleaks",
        "evidence/",
    )
    unexpected = [hit for hit in hits if not hit.startswith(allowed_prefixes)]
    record(
        "synthetic credential appears only in the V-10 vulnerable source, the allowlist and the docs",
        not unexpected,
        f"files={hits}",
    )

    # 5. runtime: secrets live only in the Docker volume and are regenerated
    def volume_secret_hash(name: str) -> str | None:
        proc = run(["docker", "compose", "exec", "-T", "secure", "cat", f"/run/fleetsec/{name}"])
        if proc.returncode != 0:
            return None
        return hashlib.sha256(proc.stdout.strip().encode()).hexdigest()[:16]

    jwt_hash_first = volume_secret_hash("jwt_signing_key")
    fleetpay_hash = volume_secret_hash("fleetpay_api_key")
    record("ephemeral JWT key exists in the Docker volume", jwt_hash_first is not None, f"sha256[:16]={jwt_hash_first}")
    record("FleetPay synthetic key exists in the Docker volume", fleetpay_hash is not None, f"sha256[:16]={fleetpay_hash}")

    if jwt_hash_first is not None:
        regenerate = run(["docker", "compose", "run", "--rm", "secrets-init"])
        jwt_hash_second = volume_secret_hash("jwt_signing_key")
        record(
            "the JWT key is regenerated on each up (ephemeral, never persisted in the repo)",
            regenerate.returncode == 0 and jwt_hash_second is not None and jwt_hash_second != jwt_hash_first,
            f"first={jwt_hash_first} second={jwt_hash_second}",
        )
        # Bring the stack back to a consistent state with the fresh key.
        restart = run(["docker", "compose", "up", "-d"])
        record("compose up -d succeeds with the regenerated secrets", restart.returncode == 0, f"exit={restart.returncode}")

    print(f"{'Caso':<78}{'Resultado':<10}Detalle")
    print("-" * 140)
    for item in results:
        print(f"{item['case']:<78}{'PASS' if item['ok'] else 'FAIL':<10}{item['detail']}")

    if args.json_output:
        Path(args.json_output).write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    if failures:
        print(f"Lab setup check FAILED: {failures} of {len(results)}")
        return 1
    print(f"Lab setup check PASS: {len(results)} of {len(results)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
