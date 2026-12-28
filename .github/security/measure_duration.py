#!/usr/bin/env python3
"""Measure end-to-end duration from PR Security Scan start to security-policy publication.

The measurement is only valid when the Security Scan run, the Security Policy Publisher run that
processed it, and the published security-policy commit status belong to the same PR head SHA and
the same explicit run/status chain. Ambiguous or missing correlation fails closed.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import GitHubClient, PipelineError, parse_iso  # noqa: E402

SCAN_NAME = "Security Scan"
SCAN_PATH = ".github/workflows/security-scan.yml"
PUBLISHER_NAME = "Security Policy Publisher"
PUBLISHER_PATH = ".github/workflows/security-policy.yml"


class MeasurementError(RuntimeError):
    """The scan, publisher run and published status cannot be correlated unambiguously."""


def _iso(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise MeasurementError(f"{label} timestamp is missing")
    try:
        parse_iso(value)
    except PipelineError as exc:
        raise MeasurementError(f"{label} timestamp is invalid: {value!r}") from exc
    return value


def _positive_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise MeasurementError(f"{label} id is invalid: {value!r}")
    return value


def latest_scan_run(client: GitHubClient, pr_number: int) -> dict:
    pr = client.request("GET", f"/repos/{client.repo}/pulls/{pr_number}")
    if not isinstance(pr, dict):
        raise MeasurementError("pull request response is invalid")
    head = str((pr.get("head") or {}).get("sha") or "")
    ref = str((pr.get("head") or {}).get("ref") or "")
    if len(head) != 40 or any(ch not in "0123456789abcdef" for ch in head):
        raise MeasurementError("pull request head SHA is missing or invalid")
    if not ref:
        raise MeasurementError("pull request head branch is missing")
    quoted_ref = urllib.parse.quote(ref, safe="")
    data = client.request(
        "GET",
        f"/repos/{client.repo}/actions/runs?event=pull_request&branch={quoted_ref}&per_page=100",
    )
    if not isinstance(data, dict) or not isinstance(data.get("workflow_runs"), list):
        raise MeasurementError("Security Scan workflow runs response is invalid")
    runs = []
    for run in data["workflow_runs"]:
        if not isinstance(run, dict):
            continue
        if (
            run.get("name") != SCAN_NAME
            or run.get("path") != SCAN_PATH
            or run.get("event") != "pull_request"
        ):
            continue
        if str(run.get("head_sha") or "") != head:
            continue
        if str(run.get("head_branch") or ref) != ref:
            continue
        _positive_int(run.get("id"), "Security Scan run")
        created = _iso(run.get("created_at"), "Security Scan run created_at")
        _iso(run.get("updated_at"), "Security Scan run updated_at")
        runs.append({**run, "created_at": created})
    if not runs:
        raise MeasurementError(
            f"no completed Security Scan run found for PR #{pr_number} head_sha {head} ref {ref}"
        )
    runs.sort(key=lambda r: (r["created_at"], int(r["id"])), reverse=True)
    return {"pr": pr, "head": head, "ref": ref, "run": runs[0]}


def correlate_status(client: GitHubClient, head: str, scan: dict) -> dict:
    scan_id = int(scan["id"])
    scan_start = parse_iso(str(scan["created_at"]))
    expected_target = f"https://github.com/{client.repo}/actions/runs/{scan_id}"
    statuses = client.paginate(f"/repos/{client.repo}/commits/{head}/statuses")
    if not isinstance(statuses, list):
        raise MeasurementError("commit statuses response is invalid")
    matches = []
    for status in statuses:
        if not isinstance(status, dict):
            continue
        if status.get("context") != "security-policy":
            continue
        target = str(status.get("target_url") or "").rstrip("/")
        if target != expected_target:
            continue
        _positive_int(status.get("id"), "security-policy status")
        created = _iso(status.get("created_at"), "security-policy status created_at")
        if parse_iso(created) < scan_start:
            raise MeasurementError(
                f"security-policy status {status.get('id')} predates Security Scan run {scan_id}"
            )
        matches.append({**status, "created_at": created})
    if not matches:
        raise MeasurementError(
            f"no security-policy status correlated to Security Scan run {scan_id} on {head}"
        )
    matches.sort(key=lambda s: (s["created_at"], int(s["id"])))
    return matches[-1]


def _paginate_event_runs(client: GitHubClient, event: str, scan_start) -> list[dict]:
    runs: list[dict] = []
    seen: set[int] = set()
    for page in range(1, 21):
        data = client.request(
            "GET",
            f"/repos/{client.repo}/actions/runs?event={event}&per_page=100&page={page}",
        )
        if not isinstance(data, dict) or not isinstance(data.get("workflow_runs"), list):
            raise MeasurementError(f"{event} workflow runs response is invalid")
        batch = data["workflow_runs"]
        stop = False
        for item in batch:
            if not isinstance(item, dict):
                continue
            run_id = item.get("id")
            if isinstance(run_id, int) and not isinstance(run_id, bool):
                if run_id in seen:
                    continue
                seen.add(run_id)
            runs.append(item)
            created = item.get("created_at")
            if isinstance(created, str) and created:
                try:
                    if parse_iso(created) < scan_start:
                        stop = True
                except PipelineError:
                    pass
        if len(batch) < 100 or stop or not batch:
            break
    return runs


def correlate_publisher_run(client: GitHubClient, scan: dict, status: dict) -> tuple[dict, dict, list[dict]]:
    scan_id = int(scan["id"])
    scan_updated = parse_iso(str(scan["updated_at"]))
    scan_start = parse_iso(str(scan["created_at"]))
    published = parse_iso(str(status["created_at"]))
    candidates = []
    for run in _paginate_event_runs(client, "workflow_run", scan_start):
        if not isinstance(run, dict):
            continue
        if (
            run.get("name") != PUBLISHER_NAME
            or run.get("path") != PUBLISHER_PATH
            or run.get("event") != "workflow_run"
            or run.get("status") != "completed"
        ):
            continue
        _positive_int(run.get("id"), "Security Policy Publisher run")
        created = _iso(run.get("created_at"), "publisher run created_at")
        updated = _iso(run.get("updated_at"), "publisher run updated_at")
        if parse_iso(created) < scan_updated:
            continue
        if parse_iso(created) > published or parse_iso(updated) < published:
            continue
        jobs_data = client.request(
            "GET",
            f"/repos/{client.repo}/actions/runs/{run['id']}/jobs?per_page=100",
        )
        if not isinstance(jobs_data, dict) or not isinstance(jobs_data.get("jobs"), list):
            continue
        jobs = jobs_data["jobs"]
        for job in jobs:
            if not isinstance(job, dict):
                continue
            if job.get("name") != "publish-status":
                continue
            if job.get("conclusion") != "success":
                continue
            started = _iso(job.get("started_at"), "publish-status job started_at")
            completed = _iso(job.get("completed_at"), "publish-status job completed_at")
            _positive_int(job.get("id"), "publish-status job")
            if parse_iso(started) <= published <= parse_iso(completed):
                candidates.append((run, job, jobs))
                break
    if not candidates:
        raise MeasurementError(
            f"no Security Policy Publisher run correlated to Security Scan run {scan_id} status {status.get('id')}"
        )
    if len(candidates) > 1:
        ids = ", ".join(str(c[0]["id"]) for c in candidates)
        raise MeasurementError(
            f"ambiguous Security Policy Publisher correlation for Security Scan run {scan_id}: runs {ids}"
        )
    return candidates[0]


def _jobs_summary(jobs: list[dict]) -> list[dict]:
    summary = []
    for job in jobs:
        if not isinstance(job, dict):
            continue
        started = job.get("started_at")
        completed = job.get("completed_at")
        duration = None
        if isinstance(started, str) and isinstance(completed, str):
            try:
                duration = round((parse_iso(completed) - parse_iso(started)).total_seconds(), 1)
            except PipelineError:
                duration = None
        summary.append({"name": job.get("name"), "conclusion": job.get("conclusion"), "duration_seconds": duration})
    return summary


def measure(client: GitHubClient, pr_number: int, label: str) -> dict:
    info = latest_scan_run(client, pr_number)
    scan = info["run"]
    head = info["head"]
    scan_id = int(scan["id"])
    status = correlate_status(client, head, scan)
    publisher, publisher_job, publisher_jobs = correlate_publisher_run(client, scan, status)
    published = parse_iso(str(status["created_at"]))
    started = parse_iso(str(scan["created_at"]))
    duration = (published - started).total_seconds()
    if duration < 0:
        raise MeasurementError("security-policy publication predates Security Scan start")
    jobs_data = client.request("GET", f"/repos/{client.repo}/actions/runs/{scan_id}/jobs?per_page=100")
    jobs = jobs_data.get("jobs", []) if isinstance(jobs_data, dict) else []
    if not isinstance(jobs, list):
        raise MeasurementError("Security Scan jobs response is invalid")
    return {
        "label": label,
        "pr": pr_number,
        "head_sha": head,
        "scan_run_id": scan_id,
        "run_id": scan_id,
        "run_created_at": scan.get("created_at"),
        "run_updated_at": scan.get("updated_at"),
        "publisher_run_id": publisher["id"],
        "publisher_run_created_at": publisher.get("created_at"),
        "publisher_run_updated_at": publisher.get("updated_at"),
        "publisher_job_id": publisher_job["id"],
        "publisher_job_started_at": publisher_job.get("started_at"),
        "publisher_job_completed_at": publisher_job.get("completed_at"),
        "security_policy_status_id": status["id"],
        "security_policy_published_at": status["created_at"],
        "security_policy_state": status.get("state"),
        "security_policy_description": status.get("description"),
        "duration_seconds": round(duration, 1),
        "duration_minutes": round(duration / 60.0, 2),
        "jobs": _jobs_summary(jobs),
        "publisher_jobs": _jobs_summary(publisher_jobs),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--label", default="run")
    args = parser.parse_args(argv)
    try:
        client = GitHubClient()
        result = measure(client, args.pr, args.label)
    except (MeasurementError, PipelineError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
