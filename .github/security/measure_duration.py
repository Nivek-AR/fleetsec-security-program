#!/usr/bin/env python3
"""Measure end-to-end duration from PR workflow start to security-policy publication."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import GitHubClient, parse_iso  # noqa: E402


def latest_scan_run(client: GitHubClient, pr_number: int) -> dict:
    pr = client.request("GET", f"/repos/{client.repo}/pulls/{pr_number}")
    head = pr["head"]["sha"]
    ref = pr["head"]["ref"]
    data = client.request(
        "GET",
        f"/repos/{client.repo}/actions/runs?event=pull_request&branch={__import__('urllib.parse').parse.quote(ref, safe='')}&per_page=100",
    )
    runs = [
        r
        for r in data.get("workflow_runs", [])
        if isinstance(r, dict)
        and r.get("name") == "Security Scan"
        and r.get("path") == ".github/workflows/security-scan.yml"
    ]
    if not runs:
        raise SystemExit("no Security Scan run found")
    runs.sort(key=lambda r: (str(r.get("created_at") or ""), int(r.get("id") or 0)), reverse=True)
    return {"pr": pr, "head": head, "run": runs[0]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--label", default="run")
    args = parser.parse_args()
    client = GitHubClient()
    info = latest_scan_run(client, args.pr)
    run = info["run"]
    run_start = parse_iso(str(run["created_at"]).replace("Z", "Z"))
    statuses = client.paginate(f"/repos/{client.repo}/commits/{info['head']}/statuses")
    policies = [s for s in statuses if s.get("context") == "security-policy"]
    policies.sort(key=lambda s: (str(s.get("created_at") or ""), int(s.get("id") or 0)))
    published = parse_iso(str(policies[-1]["created_at"])) if policies else None
    jobs = client.request("GET", f"/repos/{client.repo}/actions/runs/{run['id']}/jobs?per_page=100").get("jobs", [])
    jobs_summary = []
    for job in jobs:
        if not isinstance(job, dict):
            continue
        started = job.get("started_at")
        completed = job.get("completed_at")
        duration = None
        if started and completed:
            duration = round((parse_iso(completed) - parse_iso(started)).total_seconds(), 1)
        jobs_summary.append({"name": job.get("name"), "conclusion": job.get("conclusion"), "duration_seconds": duration})
    result = {
        "label": args.label,
        "pr": args.pr,
        "head_sha": info["head"],
        "run_id": run["id"],
        "run_created_at": run.get("created_at"),
        "run_updated_at": run.get("updated_at"),
        "security_policy_published_at": policies[-1]["created_at"] if policies else None,
        "security_policy_state": policies[-1]["state"] if policies else None,
        "duration_seconds": round((published - run_start).total_seconds(), 1) if published else None,
        "duration_minutes": round((published - run_start).total_seconds() / 60.0, 2) if published else None,
        "jobs": jobs_summary,
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
