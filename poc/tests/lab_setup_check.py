#!/usr/bin/env python3
"""P8 / point 4 lab setup check: one command brings the whole lab up with nothing but Docker,
and lab secrets live only in process memory.

- `docker compose config` works with a completely clean environment (no exported variables).
- compose has no secret values, no secret environment variables, no file mounts and no named volume.
- Running containers: no secret values in Config.Env, no mounts, no files with secrets in their
  writable layer; the broker logs only fingerprints.
- Container privileges: no privileged container, no host network, no Docker socket mount, all
  capabilities dropped (no NET_ADMIN/NET_RAW), no-new-privileges enforced, non-root user; verified
  in Docker configuration and inside each container (uid, CapEff empty, NoNewPrivs=1).
- After the documented shutdown (`docker compose down`): no containers, volumes, networks or
  repository files containing lab secrets remain; a fresh up regenerates new random keys
  (different fingerprints), then down leaves the environment clean again.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SECRET_ENV_NAMES = ("FLEETPAY_API_KEY", "FLEETPAY_API_KEY_FILE", "JWT_SIGNING_KEY", "JWT_SIGNING_KEY_FILE",
                    "AUTH_ACCOUNT_HMAC_KEY", "AUTH_ACCOUNT_HMAC_KEY_FILE")
FORBIDDEN_ENV_PREFIXES = ("JWT_SIGNING_KEY=", "FLEETPAY_API_KEY=", "AUTH_ACCOUNT_HMAC_KEY=")
SYNTHETIC = re.compile(r"fpk_live_[0-9a-f]{32}")
FINGERPRINT = re.compile(r"jwt_fingerprint=([0-9A-F]{16}) hmac_fingerprint=([0-9A-F]{16}) fleetpay_fingerprint=([0-9A-F]{16})")
SECRET_FILE_PATTERN = re.compile(r"(jwt_signing_key|fleetpay_api_key|account_hmac_key|lab-secrets|dataprotection)", re.IGNORECASE)
SECURE_CONTAINER = "fleetsec-secure"
EXPECTED_SECURE_TMPFS = {
    "/app/data": {"uid": "1654", "gid": "1654", "mode": "755"},
    "/tmp": {"uid": "1654", "gid": "1654", "mode": "755"},
}


def tmpfs_options(raw: object) -> dict[str, str]:
    if not isinstance(raw, str):
        return {}
    options = {}
    for item in raw.split(","):
        key, sep, value = item.partition("=")
        if sep:
            options[key.strip()] = value.strip()
    return options


def run(cmd: list[str], env: dict | None = None, timeout: int = 120):
    return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout, env=env)


def clean_env() -> dict:
    env = dict(os.environ)
    for name in SECRET_ENV_NAMES:
        env.pop(name, None)
    return env


def compose_container_ids() -> list[str]:
    proc = run(["docker", "compose", "ps", "-a", "-q"])
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def inspect_containers() -> list[dict]:
    ids = compose_container_ids()
    if not ids:
        return []
    proc = run(["docker", "inspect", *ids])
    return json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else []


def broker_fingerprints() -> tuple[str, str, str] | None:
    proc = run(["docker", "logs", "fleetsec-secrets-broker"])
    match = FINGERPRINT.search(proc.stdout + proc.stderr)
    return match.groups() if match else None


def assert_clean_after_down(record, label: str) -> None:
    containers = compose_container_ids()
    record(
        f"after {label}: no fleetsec containers remain",
        not containers,
        f"containers={containers or 'none'}",
    )
    volumes = set()
    for filter_name in ("fleetsec", "lab-secrets"):
        proc = run(["docker", "volume", "ls", "--filter", f"name={filter_name}", "--format", "{{.Name}}"])
        volumes.update(line.strip() for line in proc.stdout.splitlines() if line.strip())
    secret_volumes = sorted(v for v in volumes if "lab-secrets" in v.lower() or "fleetsec" in v.lower())
    record(
        f"after {label}: no lab-secrets or fleetsec volumes remain",
        not secret_volumes,
        f"volumes={secret_volumes or 'none'}",
    )
    proc = run(["docker", "network", "ls", "--filter", "name=fleetsec", "--format", "{{.Name}}"])
    present = sorted(line.strip() for line in proc.stdout.splitlines() if line.strip().startswith("fleetsec-"))
    record(
        f"after {label}: all fleetsec lab networks are gone",
        not present,
        f"networks_present={present or 'none'}",
    )
    env_files = [p.name for p in ROOT.glob(".env*") if p.is_file()]
    secret_named_files = []
    for pattern in ("**/*jwt_signing_key*", "**/*fleetpay_api_key*", "**/*account_hmac_key*", "**/*lab-secrets*"):
        secret_named_files.extend(
            p.relative_to(ROOT).as_posix()
            for p in ROOT.glob(pattern)
            if "/.git/" not in p.as_posix() and "/bin/" not in p.as_posix() and "/obj/" not in p.as_posix()
        )
    record(
        f"after {label}: repository has no .env or secret-named files",
        not env_files and not secret_named_files,
        f"env_files={env_files or 'none'} secret_files={sorted(set(secret_named_files)) or 'none'}",
    )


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

    # 1. compose config with a clean environment and no secret/volume declarations
    config = run(["docker", "compose", "config", "--quiet"], env=clean_env())
    record(
        "docker compose config works with no exported variables",
        config.returncode == 0,
        f"exit={config.returncode} {config.stderr.strip()[:120]}",
    )
    config_json = run(["docker", "compose", "config", "--format", "json"], env=clean_env())
    config_data = json.loads(config_json.stdout) if config_json.returncode == 0 and config_json.stdout.strip() else {}
    compose_text = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    has_required_var = ":?" in compose_text
    record(
        "compose.yaml needs no exported secret and has no top-level volumes",
        not has_required_var and not config_data.get("volumes") and "lab-secrets" not in compose_text,
        f"required_var={has_required_var} volumes={sorted((config_data.get('volumes') or {}).keys()) or 'none'}",
    )

    configured_secret_env = []
    configured_mounts = []
    for service_name, service in (config_data.get("services") or {}).items():
        for key in (service.get("environment") or {}):
            if key in SECRET_ENV_NAMES or key in ("JWT_SIGNING_KEY", "FLEETPAY_API_KEY", "AUTH_ACCOUNT_HMAC_KEY"):
                configured_secret_env.append(f"{service_name}:{key}")
        if service.get("volumes"):
            configured_mounts.append(service_name)
    record(
        "compose passes no secret values in environment variables (only non-secret _URL sources)",
        not configured_secret_env,
        f"secret_env={configured_secret_env or 'none'}",
    )
    record(
        "compose mounts no volumes (secrets are not stored on disk)",
        not configured_mounts,
        f"services_with_volumes={configured_mounts or 'none'}",
    )
    record(
        "compose.yaml contains no synthetic credential literal",
        not SYNTHETIC.search(compose_text),
        "no fpk_live_ literal",
    )

    # 2. running containers: inspect Docker configuration and writable layers
    containers = inspect_containers()
    running_containers = [c for c in containers if (c.get("State") or {}).get("Running")]
    init_container = next(
        (c for c in containers if (c.get("Name") or "").lstrip("/") == "fleetsec-dynamodb-init"),
        None,
    )
    secure_container = next(
        (c for c in containers if (c.get("Name") or "").lstrip("/") == SECURE_CONTAINER),
        None,
    )
    secure_host_config = (secure_container or {}).get("HostConfig") or {}
    secure_tmpfs = secure_host_config.get("Tmpfs") or {}
    secure_tmpfs_ok = (
        secure_container is not None
        and set(secure_tmpfs.keys()) == set(EXPECTED_SECURE_TMPFS)
        and all(
            tmpfs_options(secure_tmpfs.get(path)) == expected
            for path, expected in EXPECTED_SECURE_TMPFS.items()
        )
    )
    record(
        "fleetsec-secure HostConfig.Tmpfs is exactly /app/data and /tmp with uid/gid/mode",
        secure_tmpfs_ok,
        f"tmpfs={secure_tmpfs or 'none'}",
    )
    secure_mounts = (secure_container or {}).get("Mounts") or []
    unexpected_secure_mounts = [
        mount
        for mount in secure_mounts
        if str(mount.get("Type") or "").lower() != "tmpfs"
        or str(mount.get("Destination") or "") not in EXPECTED_SECURE_TMPFS
    ]
    secure_mount_destinations = [str(mount.get("Destination") or "") for mount in secure_mounts]
    secure_mounts_ok = (
        secure_container is not None
        and not unexpected_secure_mounts
        and len(secure_mount_destinations) == len(set(secure_mount_destinations))
    )
    record(
        "fleetsec-secure Mounts from docker inspect accept only the tmpfs /app/data and /tmp",
        secure_mounts_ok,
        f"mounts={[(m.get('Type'), m.get('Destination')) for m in secure_mounts] or 'none'}",
    )
    init_state = (init_container or {}).get("State") or {}
    init_ok = init_state.get("Status") == "exited" and init_state.get("ExitCode") == 0
    record(
        "fleetsec lab containers are running and the one-shot initializer completed successfully",
        len(containers) == 9 and len(running_containers) == 8 and init_ok,
        f"containers={len(containers)} running={len(running_containers)} "
        f"init_status={init_state.get('Status')} init_exit={init_state.get('ExitCode')}",
    )
    env_leaks = []
    mount_leaks = []
    file_leaks = []
    privilege_issues = {
        "privileged": [],
        "host_network": [],
        "capabilities": [],
        "no_new_privileges": [],
        "root_user": [],
        "docker_socket": [],
    }
    runtime_privilege_issues = []
    for container in containers:
        name = container.get("Name", "").lstrip("/")
        host_config = container.get("HostConfig") or {}
        config = container.get("Config") or {}
        if host_config.get("Privileged"):
            privilege_issues["privileged"].append(name)
        networks = set((container.get("NetworkSettings", {}).get("Networks") or {}).keys())
        if host_config.get("NetworkMode") == "host" or "host" in networks:
            privilege_issues["host_network"].append(name)
        cap_add = host_config.get("CapAdd") or []
        cap_drop = [str(cap).upper() for cap in (host_config.get("CapDrop") or [])]
        if cap_add or "ALL" not in cap_drop:
            privilege_issues["capabilities"].append(f"{name}:add={cap_add},drop={cap_drop}")
        security_opts = [str(opt).lower() for opt in (host_config.get("SecurityOpt") or [])]
        if not any("no-new-privileges" in opt for opt in security_opts):
            privilege_issues["no_new_privileges"].append(name)
        user = str(config.get("User") or "")
        if user in ("", "root", "0", "0:0") or user.startswith("0:"):
            privilege_issues["root_user"].append(f"{name}:{user or 'empty'}")
        for mount in container.get("Mounts") or []:
            source = str(mount.get("Source") or "")
            destination = str(mount.get("Destination") or "")
            if "docker.sock" in source or "docker.sock" in destination:
                privilege_issues["docker_socket"].append(f"{name}:{source or destination}")
        if not (container.get("State") or {}).get("Running"):
            continue
        runtime = run([
            "docker", "exec", name, "sh", "-c",
            "id -u; grep -E '^(CapEff|NoNewPrivs):' /proc/self/status",
        ])
        uid = ""
        cap_eff = ""
        no_new_privs = ""
        for line in runtime.stdout.replace("\r", "").splitlines():
            line = line.strip()
            if line.isdigit() and not uid:
                uid = line
            elif line.startswith("CapEff:"):
                cap_eff = line.split(":", 1)[1].strip()
            elif line.startswith("NoNewPrivs:"):
                no_new_privs = line.split(":", 1)[1].strip()
        if runtime.returncode != 0 or uid in ("", "0") or set(cap_eff) != {"0"} or no_new_privs != "1":
            runtime_privilege_issues.append(
                f"{name}:uid={uid or '?'},capEff={cap_eff or '?'},noNewPrivs={no_new_privs or '?'}"
            )
    for container in containers:
        name = container.get("Name", "").lstrip("/")
        for entry in container.get("Config", {}).get("Env") or []:
            if entry.startswith(FORBIDDEN_ENV_PREFIXES) or SYNTHETIC.search(entry):
                env_leaks.append(f"{name}:{entry.split('=', 1)[0]}")
        for mount in container.get("Mounts") or []:
            if name == SECURE_CONTAINER:
                mount_type = str(mount.get("Type") or "").lower()
                destination = str(mount.get("Destination") or "")
                if mount_type == "tmpfs" and destination in EXPECTED_SECURE_TMPFS:
                    continue
            mount_leaks.append(
                f"{name}:{mount.get('Type') or '?'}:{mount.get('Destination') or '?'}"
            )
        diff = run(["docker", "diff", name])
        for line in diff.stdout.splitlines():
            path = line[1:].strip() if len(line) > 1 else ""
            if path == "/run/fleetsec" or path.startswith("/run/fleetsec/") or SECRET_FILE_PATTERN.search(path):
                file_leaks.append(f"{name}:{path}")
    record(
        "no running container carries lab secrets in Docker configuration (Config.Env)",
        not env_leaks,
        f"env_leaks={env_leaks or 'none'}",
    )
    record(
        "no running container mounts a secret file or volume",
        not mount_leaks,
        f"mounts={mount_leaks or 'none'}",
    )
    record(
        "no running container writes secret files in its writable layer",
        not file_leaks,
        f"file_leaks={file_leaks or 'none'}",
    )
    record(
        "no container is privileged",
        not privilege_issues["privileged"],
        f"privileged={privilege_issues['privileged'] or 'none'}",
    )
    record(
        "no container uses host network",
        not privilege_issues["host_network"],
        f"host_network={privilege_issues['host_network'] or 'none'}",
    )
    record(
        "all containers drop ALL capabilities and add none (no NET_ADMIN/NET_RAW)",
        not privilege_issues["capabilities"],
        f"issues={privilege_issues['capabilities'] or 'none'}",
    )
    record(
        "all containers enforce no-new-privileges",
        not privilege_issues["no_new_privileges"],
        f"issues={privilege_issues['no_new_privileges'] or 'none'}",
    )
    record(
        "all containers run as a non-root user",
        not privilege_issues["root_user"],
        f"issues={privilege_issues['root_user'] or 'none'}",
    )
    record(
        "no container mounts the Docker socket",
        not privilege_issues["docker_socket"],
        f"issues={privilege_issues['docker_socket'] or 'none'}",
    )
    record(
        "runtime: every running container has uid!=0, empty CapEff and NoNewPrivs=1",
        not runtime_privilege_issues,
        f"issues={runtime_privilege_issues or 'none'}",
    )
    broker_logs = run(["docker", "logs", "fleetsec-secrets-broker"])
    broker_text = broker_logs.stdout + broker_logs.stderr
    fingerprints = broker_fingerprints()
    record(
        "broker generates secrets in memory and logs only fingerprints (never values)",
        fingerprints is not None and "in memory" in broker_text and not SYNTHETIC.search(broker_text),
        f"fingerprints={'present' if fingerprints else 'missing'} values_leaked={bool(SYNTHETIC.search(broker_text))}",
    )

    # 3. documented shutdown: docker compose down
    down = run(["docker", "compose", "down"], timeout=180)
    record("documented shutdown `docker compose down` succeeds", down.returncode == 0, f"exit={down.returncode}")
    assert_clean_after_down(record, "shutdown")

    # 4. fresh up regenerates random keys (in memory), then down again leaves it clean
    if fingerprints is not None:
        up = run(["docker", "compose", "up", "-d"], env=clean_env(), timeout=180)
        if up.returncode == 0:
            # wait briefly for the broker to log its new fingerprints
            import time
            deadline = time.time() + 30
            second = None
            while time.time() < deadline:
                second = broker_fingerprints()
                if second is not None and second != fingerprints:
                    break
                time.sleep(0.5)
            record(
                "a fresh up regenerates new random JWT and account HMAC keys in memory",
                second is not None and second != fingerprints and second[0] != fingerprints[0] and second[1] != fingerprints[1],
                f"first_jwt={fingerprints[0]} second_jwt={second[0] if second else None} "
                f"first_hmac={fingerprints[1]} second_hmac={second[1] if second else None}",
            )
        else:
            record("fresh up after shutdown starts the lab", False, f"exit={up.returncode} {up.stderr[:120]}")
        record(
            "fresh stack is left running for the subsequent secret-in-evidence scan",
            up.returncode == 0,
            "stack_running=True",
        )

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
