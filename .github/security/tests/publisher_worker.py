#!/usr/bin/env python3
"""File-backed fake GitHub client worker for two-process publisher serialization test."""

from __future__ import annotations

import copy
import json
import os
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

TESTS_DIR = Path(__file__).resolve().parent
SECURITY_DIR = TESTS_DIR.parent
REPO_ROOT = SECURITY_DIR.parents[1]
sys.path.insert(0, str(SECURITY_DIR))

import common  # noqa: E402
import publish_medium_issues  # noqa: E402

REPO = "Nivek-AR/fleetsec-security-program"
HEAD_SHA = "a" * 40


class FileIssueClient:
    def __init__(self, store_dir: str, repo: str = REPO):
        self.root = Path(store_dir)
        self.repo = repo
        for name in ("issues", "comments"):
            (self.root / name).mkdir(parents=True, exist_ok=True)

    def _read(self, path: Path):
        return json.loads(path.read_text(encoding="utf-8"))

    def _write(self, path: Path, value) -> None:
        tmp = path.with_name(path.name + f".{os.getpid()}.{uuid.uuid4().hex}.tmp")
        tmp.write_text(json.dumps(value), encoding="utf-8")
        os.replace(tmp, path)

    def request(self, method, path, payload=None, expected=(200,)):
        parsed = urlparse(path)
        p = parsed.path
        q = parse_qs(parsed.query)
        if method == "GET" and p.startswith(f"/repos/{self.repo}/labels/"):
            return {"name": unquote(p.rsplit("/", 1)[1])}
        if method == "GET" and p == f"/repos/{self.repo}/issues":
            label = (q.get("labels") or [""])[0]
            time.sleep(0.05)
            items = []
            for file in sorted((self.root / "issues").glob("*.json")):
                issue = self._read(file)
                names = [str(x.get("name")) for x in issue.get("labels", [])]
                if label in names and not issue.get("pull_request"):
                    items.append(copy.deepcopy(issue))
            return items
        if method == "POST" and p == f"/repos/{self.repo}/issues":
            time.sleep(0.05)
            number = int(time.time_ns() % 1_000_000) + os.getpid()
            issue = {
                "number": number,
                "title": payload["title"],
                "body": payload["body"],
                "labels": [{"name": label} for label in payload.get("labels", [])],
                "state": "open",
                "pull_request": False,
            }
            self._write(self.root / "issues" / f"{number}-{uuid.uuid4().hex}.json", issue)
            self._write(self.root / "comments" / f"{number}.json", [])
            return copy.deepcopy(issue)
        if p.startswith(f"/repos/{self.repo}/issues/"):
            rest = p[len(f"/repos/{self.repo}/issues/") :]
            if rest.endswith("/comments") and method == "POST":
                number = int(rest.split("/", 1)[0])
                comments_file = self.root / "comments" / f"{number}.json"
                comments = self._read(comments_file) if comments_file.is_file() else []
                comment = {"id": len(comments) + 1, "body": payload["body"]}
                comments.append(comment)
                self._write(comments_file, comments)
                return comment
            if method == "PATCH":
                number = int(rest)
                for file in (self.root / "issues").glob("*.json"):
                    issue = self._read(file)
                    if int(issue["number"]) == number:
                        issue.update(payload)
                        self._write(file, issue)
                        return copy.deepcopy(issue)
                raise common.PipelineError("issue missing")
        if method == "GET" and p.startswith(f"/repos/{self.repo}/pulls/"):
            number = int(p.rsplit("/", 1)[1])
            pull_file = self.root / "pulls" / f"{number}.json"
            if not pull_file.is_file():
                raise common.PipelineError("pull request missing")
            return self._read(pull_file)
        raise AssertionError(f"unexpected request {method} {path}")


def main() -> int:
    store_dir, lock_path, run_id = sys.argv[1], sys.argv[2], int(sys.argv[3])
    root = Path(store_dir)
    (root / "pulls").mkdir(parents=True, exist_ok=True)
    pull_path = root / "pulls" / "42.json"
    if not pull_path.is_file():
        pull_path.write_text(json.dumps({"number": 42, "head": {"sha": HEAD_SHA}}), encoding="utf-8")
    client = FileIssueClient(store_dir)
    policy = common.load_policy(SECURITY_DIR)
    finding = {
        "id": "zap:10038:GET:/api/v1/drivers/1",
        "scanner": "zap",
        "rule": "10038:Medium finding",
        "severity": "MEDIUM",
        "path": "GET /api/v1/drivers/1",
        "message": "medium finding",
    }
    publish_medium_issues.publish_medium_findings(
        client, policy, run_id, HEAD_SHA, 42, [finding], lock_path=lock_path
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
