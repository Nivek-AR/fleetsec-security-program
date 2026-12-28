#!/usr/bin/env python3
"""Download a pinned CI tool release, verify its SHA-256 and install the binary."""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import platform
import tarfile
import urllib.request
import zipfile
from pathlib import Path

TOOLS = {
    ("trivy", "0.77.0"): {
        "url": "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz",
        "sha256": "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
        "member": "trivy",
        "binary": "trivy",
        "format": "tar.gz",
    },
    ("terraform", "1.17.3"): {
        "url": "https://releases.hashicorp.com/terraform/1.17.3/terraform_1.17.3_linux_amd64.zip",
        "sha256": "c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510",
        "member": "terraform",
        "binary": "terraform",
        "format": "zip",
    },
    ("gitleaks", "8.30.1"): {
        "url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
        "sha256": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
        "member": "gitleaks",
        "binary": "gitleaks",
        "format": "tar.gz",
    },
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", required=True, choices=["trivy", "gitleaks", "terraform"])
    parser.add_argument("--version", required=True)
    parser.add_argument("--dest", required=True)
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise SystemExit("install_tool.py supports Linux x86_64 runners only")
    spec = TOOLS.get((args.tool, args.version))
    if spec is None:
        raise SystemExit(f"unsupported pinned tool: {args.tool} {args.version}")
    dest = Path(args.dest).expanduser()
    bin_dir = dest / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    target = bin_dir / spec["binary"]
    if target.is_file() and os.access(target, os.X_OK):
        print(target)
        return 0
    req = urllib.request.Request(spec["url"], headers={"User-Agent": "fleetsec-security-pipeline"})
    with urllib.request.urlopen(req, timeout=120) as response:
        archive = response.read()
    digest = hashlib.sha256(archive).hexdigest()
    if digest != spec["sha256"]:
        raise SystemExit(f"checksum mismatch for {args.tool}: {digest}")
    if spec.get("format") == "zip":
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            data = zf.read(spec["member"])
    else:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            member = tar.getmember(spec["member"])
            data = tar.extractfile(member).read()
    target.write_bytes(data)
    target.chmod(0o755)
    print(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
