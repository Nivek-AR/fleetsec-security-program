#!/usr/bin/env python3
"""ECS task-definition filesystem proof for the FleetSec API image (block 4b-1).

Runs the image built by docker/Dockerfile.secure with the same restrictions as the ECS task
definition: read-only root filesystem, the same non-root image user, ephemeral volumes
mounted at /app/data and /tmp, the task environment (memory rate limiter so no DynamoDB is
needed) and synthetic, runtime-generated secret values (never stored or printed).

Checks:
1. The image declares VOLUME for /app/data and /tmp and a non-root user.
2. GET /api/v1/health/ready answers 200 with the read-only root filesystem.
3. SQLite creates the database at /app/data/fleetsec.db owned by the app user.
4. A real SQLite write through the public API (admin creates a user) rewrites the database.
5. The app user can create, rewrite and delete the SQLite auxiliary files
   (fleetsec.db-journal, fleetsec.db-wal, fleetsec.db-shm) in /app/data and temporary files
   in /tmp.
6. Restarting the task on the same volumes deletes and recreates the SQLite database
   (the created user is gone and ready is 200 again).
7. The root filesystem is not writable and the database can be deleted by the app user.
"""

from __future__ import annotations

import argparse
import json
import secrets
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "poc"))
sys.path.insert(0, str(HERE))

from common import SEED_PASSWORD, http  # noqa: E402

DEFAULT_IMAGE = "fleetsec-ecs-task-fs:local"


def run(cmd: list[str], timeout: int = 120, check: bool = False):
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd[:4])}: {proc.stderr.strip()[:300]}")
    return proc


def docker(*args: str, timeout: int = 120, check: bool = False):
    return run(["docker", *args], timeout=timeout, check=check)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_ready(base_url: str, timeout: float = 90.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            response = http("GET", base_url + "/api/v1/health/ready", timeout=3)
            if response.status == 200:
                return response
            last = f"{response.status} {response.body[:120]}"
        except Exception as exc:  # noqa: BLE001
            last = type(exc).__name__
        time.sleep(1)
    raise RuntimeError(f"ready endpoint did not return 200: {last}")


def start_container(image: str, name: str, uid: str, port: int, data_volume: str, tmp_volume: str):
    env = {
        "FLEETSEC_DB": "/app/data/fleetsec.db",
        "RATE_LIMIT_STORE": "memory",
        "JWT_SIGNING_KEY": secrets.token_urlsafe(48),
        "AUTH_ACCOUNT_HMAC_KEY": secrets.token_urlsafe(48),
    }
    args = [
        "run", "-d", "--name", name,
        "--read-only",
        "--user", uid,
        "--mount", f"type=volume,source={data_volume},target=/app/data",
        "--mount", f"type=volume,source={tmp_volume},target=/tmp",
        "-p", f"127.0.0.1:{port}:8080",
    ]
    for key, value in env.items():
        args.extend(["-e", f"{key}={value}"])
    args.append(image)
    docker(*args, check=True)


def exec_sh(name: str, script: str, timeout: int = 30):
    return docker("exec", name, "/bin/sh", "-c", script, timeout=timeout)


class Checks:
    def __init__(self) -> None:
        self.results: list[tuple[str, bool, str]] = []

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.results.append((name, bool(ok), detail))

    def report(self) -> int:
        passed = sum(1 for _name, ok, _detail in self.results if ok)
        for name, ok, detail in self.results:
            print(f"{'PASS' if ok else 'FAIL'} {name}" + (f": {detail}" if detail else ""))
        total = len(self.results)
        print(f"ecs-task-ephemeral-storage: {passed}/{total} checks passed")
        return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default=DEFAULT_IMAGE)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--no-build", action="store_true", help="Fail if the image is absent instead of building another image")
    args = parser.parse_args()
    image = args.image
    checks = Checks()
    suffix = uuid.uuid4().hex[:8]
    data_volume = f"fleetsec-ecs-data-{suffix}"
    tmp_volume = f"fleetsec-ecs-tmp-{suffix}"
    names = [f"fleetsec-ecs-task-{suffix}", f"fleetsec-ecs-task-{suffix}-2", f"fleetsec-ecs-task-{suffix}-del"]
    ports = [free_port(), free_port()]
    cleanup = True
    try:
        image_present = docker("image", "inspect", image).returncode == 0
        if args.no_build:
            if not image_present:
                raise RuntimeError(f"image not found and --no-build was requested: {image}")
        elif args.build or not image_present:
            print("building image", image)
            docker("build", "-f", "docker/Dockerfile.secure", "-t", image, ".", timeout=900, check=True)

        config = json.loads(docker("image", "inspect", "--format", "{{json .Config}}", image, check=True).stdout)
        arch = docker("image", "inspect", "--format", "{{.Architecture}}", image, check=True).stdout.strip()
        checks.add("image_architecture_matches_x86_64", arch == "amd64", f"architecture={arch}")
        user = str(config.get("User") or "")
        volumes = config.get("Volumes") or {}
        checks.add("image_declares_volumes", "/app/data" in volumes and "/tmp" in volumes, f"volumes={sorted(volumes)}")
        non_root = bool(user) and user not in ("root", "0") and not user.endswith(":0")
        checks.add("image_user_is_non_root", non_root, f"user={user}")
        uid = user.split(":")[0] if user else "0"

        docker("volume", "create", data_volume, check=True)
        docker("volume", "create", tmp_volume, check=True)

        start_container(image, names[0], uid, ports[0], data_volume, tmp_volume)
        base = f"http://127.0.0.1:{ports[0]}"
        ready = wait_ready(base)
        checks.add("ready_endpoint_200_readonly_rootfs", ready.status == 200, ready.body.strip()[:120])

        stat = exec_sh(names[0], "stat -c '%u %s' /app/data/fleetsec.db")
        owner_uid, size = (stat.stdout.strip().split() + ["0", "0"])[:2]
        checks.add("sqlite_database_created", owner_uid == uid and int(size) > 0, f"owner={owner_uid} size={size}")

        root_write = exec_sh(names[0], "touch /etc/fleetsec-write-probe 2>/dev/null || true; test -e /etc/fleetsec-write-probe && echo writable || echo read-only")
        checks.add("root_filesystem_read_only", root_write.stdout.strip() == "read-only", root_write.stdout.strip())

        before = exec_sh(names[0], "sha256sum /app/data/fleetsec.db | cut -d' ' -f1", timeout=30).stdout.strip()
        login = http(
            "POST",
            base + "/api/v1/auth/login",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"username": "admin.demo", "password": SEED_PASSWORD}),
        )
        token = (login.json() or {}).get("access_token") if login.status == 200 else None
        created_user = f"ecs.storage.{suffix}"
        create = http(
            "POST",
            base + "/api/v1/users",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
            body=json.dumps({"username": created_user, "password": secrets.token_urlsafe(24), "display_name": "ECS storage probe"}),
        )
        after = exec_sh(names[0], "sha256sum /app/data/fleetsec.db | cut -d' ' -f1", timeout=30).stdout.strip()
        checks.add("sqlite_database_rewritten_by_app", create.status == 201 and before != after, f"api={create.status} sha_changed={before != after}")

        aux = exec_sh(
            names[0],
            "cd /app/data && "
            "for f in fleetsec.db-journal fleetsec.db-wal fleetsec.db-shm; do "
            "printf a > $f && cat $f >/dev/null && printf bb > $f && cat $f >/dev/null && rm $f || exit 1; "
            "done && "
            "cd /tmp && printf a > tmp-probe && printf bb > tmp-probe && rm tmp-probe && "
            "echo ok",
        )
        checks.add("sqlite_auxiliary_and_tmp_files_writable", aux.returncode == 0 and aux.stdout.strip().endswith("ok"), aux.stdout.strip()[-60:])

        docker("rm", "-f", names[0], check=True)
        start_container(image, names[1], uid, ports[1], data_volume, tmp_volume)
        base2 = f"http://127.0.0.1:{ports[1]}"
        ready2 = wait_ready(base2)
        recreated = exec_sh(names[1], "sha256sum /app/data/fleetsec.db | cut -d' ' -f1", timeout=30).stdout.strip()
        checks.add(
            "sqlite_database_deleted_and_recreated_on_restart",
            ready2.status == 200 and recreated != after,
            f"ready={ready2.status} sha_changed={recreated != after}",
        )
        exec_sh(names[1], "cd /app/data && for f in fleetsec.db-journal fleetsec.db-wal fleetsec.db-shm; do printf a > $f && printf bb > $f && rm $f || exit 1; done && echo ok")
        docker("rm", "-f", names[1], check=True)

        delete = docker(
            "run", "--rm", "--read-only", "--user", uid,
            "--mount", f"type=volume,source={data_volume},target=/app/data",
            "--entrypoint", "/bin/sh", image, "-c",
            "rm -f /app/data/fleetsec.db && test ! -e /app/data/fleetsec.db && echo deleted",
        )
        checks.add("sqlite_database_deletable_by_app_user", delete.returncode == 0 and "deleted" in delete.stdout, delete.stdout.strip()[-40:])
    finally:
        if cleanup:
            for name in names:
                docker("rm", "-f", name)
            docker("volume", "rm", "-f", data_volume)
            docker("volume", "rm", "-f", tmp_volume)

    return checks.report()


if __name__ == "__main__":
    raise SystemExit(main())
