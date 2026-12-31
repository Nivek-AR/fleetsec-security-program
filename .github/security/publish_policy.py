#!/usr/bin/env python3
"""Trusted security-policy publisher: reads code/config from main and publishes commit status."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import (  # noqa: E402
    ARTIFACT_DOWNLOAD_HTTP_REQUESTS,
    DEFAULT_REQUEST_RETRIES,
    GitHubApiError,
    GitHubClient,
    PipelineError,
    atomic_write_json,
    iso_now,
    load_policy,
    parse_iso,
    sanitize_text,
    utcnow,
)
from evaluate_core import (  # noqa: E402
    codeowners_for_path,
    extract_body_marker,
    extract_file_from_artifact_zip_bytes,
    extract_report_from_artifact_zip_bytes,
    parse_codeowners,
    sanitize_description,
    validate_trusted_report,
)


def load_event(env: dict | None = None) -> tuple[str, dict]:
    source = os.environ if env is None else env
    path = source.get("GITHUB_EVENT_PATH", "")
    if not path or not Path(path).is_file():
        raise PipelineError("GITHUB_EVENT_PATH missing")
    event = json.loads(Path(path).read_text(encoding="utf-8"))
    name = source.get("EVENT_NAME") or source.get("GITHUB_EVENT_NAME") or ""
    if not name:
        raise PipelineError("EVENT_NAME missing")
    return name, event


def verify_run(client: GitHubClient, policy: dict, run_id: int) -> dict:
    run = client.request("GET", f"/repos/{client.repo}/actions/runs/{run_id}")
    if not isinstance(run, dict):
        raise PipelineError("invalid workflow run response")
    wf = policy["trusted_workflow"]
    if run.get("name") != wf["name"]:
        raise PipelineError("untrusted workflow name")
    if run.get("path") != wf["path"]:
        raise PipelineError("untrusted workflow path")
    if (run.get("repository") or {}).get("full_name") != client.repo:
        raise PipelineError("untrusted workflow repository")
    if run.get("event") not in wf["allowed_events"]:
        raise PipelineError("untrusted workflow event")
    if run.get("status") != "completed":
        raise PipelineError("source workflow run is not completed")
    return run


def list_run_jobs(client: GitHubClient, run_id: int, *, max_pages: int = 10) -> list[dict]:
    jobs: list[dict] = []
    for page in range(1, max(1, int(max_pages)) + 1):
        data = client.request(
            "GET",
            f"/repos/{client.repo}/actions/runs/{run_id}/jobs?per_page=100&page={page}",
        )
        batch = data.get("jobs") if isinstance(data, dict) else None
        if not isinstance(batch, list):
            raise PipelineError("invalid jobs response")
        jobs.extend(batch)
        if len(batch) < 100:
            return jobs
    raise PipelineError(f"jobs pagination limit exceeded ({max_pages} pages)")


def list_run_artifacts(client: GitHubClient, run_id: int, *, max_pages: int = 10) -> list[dict]:
    artifacts: list[dict] = []
    for page in range(1, max(1, int(max_pages)) + 1):
        data = client.request(
            "GET",
            f"/repos/{client.repo}/actions/runs/{run_id}/artifacts?per_page=100&page={page}",
        )
        batch = data.get("artifacts") if isinstance(data, dict) else None
        if not isinstance(batch, list):
            raise PipelineError("invalid artifacts response")
        artifacts.extend(batch)
        if len(batch) < 100:
            return artifacts
    raise PipelineError(f"artifacts pagination limit exceeded ({max_pages} pages)")


def _failure_cause(exc: Exception) -> str:
    if isinstance(exc, PipelineError):
        detail = sanitize_text(str(exc), 90)
        if detail:
            return detail
    return type(exc).__name__


def evaluate_source_run(
    client: GitHubClient,
    policy: dict,
    run_id: int,
    target_commit: str,
    security_dir: Path | str,
) -> dict:
    run = verify_run(client, policy, run_id)
    api_limits = policy.get("api_limits") if isinstance(policy.get("api_limits"), dict) else {}
    jobs = list_run_jobs(
        client, run_id, max_pages=int(api_limits.get("scan_jobs_max_pages", 2))
    )
    artifacts = list_run_artifacts(
        client, run_id, max_pages=int(api_limits.get("scan_artifacts_max_pages", 2))
    )
    artifacts_by_name: dict[str, list[dict]] = {}
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            continue
        name = str(artifact.get("name") or "")
        artifacts_by_name.setdefault(name, []).append(artifact)

    hard_failures: list[str] = []
    blockers: set[str] = set()
    gate_failures: list[str] = []
    reports: dict[str, dict] = {}
    jobs_by_name: dict[str, list[dict]] = {}
    for job in jobs:
        if not isinstance(job, dict):
            continue
        jobs_by_name.setdefault(str(job.get("name") or ""), []).append(job)

    def artifact_bytes(name: str) -> bytes | None:
        items = artifacts_by_name.get(name, [])
        if len(items) != 1:
            if len(items) > 1:
                hard_failures.append(f"duplicate artifact {name}")
            return None
        artifact = items[0]
        if artifact.get("expired"):
            hard_failures.append(f"expired artifact {name}")
            return None
        try:
            return client.download_artifact_zip(int(artifact["id"]))
        except Exception as exc:  # noqa: BLE001
            hard_failures.append(f"artifact {name} download failed: {type(exc).__name__}")
            return None

    for job_policy in policy["required_jobs"]:
        job_name = job_policy["name"]
        matches = jobs_by_name.get(job_name, [])
        if len(matches) != 1:
            hard_failures.append(f"expected job {job_name} missing or duplicated")
            continue
        job = matches[0]
        if int(job.get("run_id") or 0) != run_id:
            hard_failures.append(f"job {job_name} run mismatch")
            continue
        status = job.get("status")
        conclusion = job.get("conclusion")
        if status != "completed":
            hard_failures.append(f"job {job_name} not completed")
            continue
        if conclusion not in ("success", "failure"):
            hard_failures.append(f"job {job_name} conclusion {conclusion}")
            continue
        if job_name == "build-and-test" and conclusion != "success":
            hard_failures.append("build-and-test failed (never skipped)")
            continue
        artifact_name = job_policy["artifact"]
        zip_bytes = artifact_bytes(artifact_name)
        if zip_bytes is None:
            hard_failures.append(f"missing report artifact {artifact_name}")
            continue
        try:
            report = extract_report_from_artifact_zip_bytes(zip_bytes, "report.json")
            validate_trusted_report(job_policy, report, target_commit, policy, security_dir=security_dir)
        except Exception as exc:  # noqa: BLE001
            hard_failures.append(f"invalid report for {job_name}: {_failure_cause(exc)}")
            continue
        reports[job_name] = report
        job_blocking = [str(x) for x in report.get("blocking", [])]
        if conclusion == "success":
            if job_blocking:
                hard_failures.append(f"job {job_name} success with blocking findings")
            continue
        if conclusion == "failure":
            if not job_policy.get("allow_break_glass"):
                hard_failures.append(f"job {job_name} failed and cannot be waived")
                continue
            if not job_blocking:
                hard_failures.append(f"job {job_name} failed without blocking findings")
                continue
            gate_failures.append(job_name)
            blockers.update(job_blocking)

    for extra in policy.get("extra_artifacts", []):
        if extra == "sbom":
            zip_bytes = artifact_bytes("sbom")
            if zip_bytes is None:
                hard_failures.append("missing sbom artifact")
            else:
                try:
                    raw = extract_file_from_artifact_zip_bytes(zip_bytes, "sbom.cdx.json")
                    sbom = json.loads(raw.decode("utf-8"))
                    if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components") or not sbom.get("dependencies"):
                        raise PipelineError("SBOM inventory incomplete")
                    expected_hash = ((reports.get("sbom") or {}).get("metadata") or {}).get("sbom_sha256")
                    actual_hash = hashlib.sha256(raw).hexdigest()
                    if not isinstance(expected_hash, str) or not expected_hash or expected_hash != actual_hash:
                        raise PipelineError("SBOM artifact does not match validated current-run inventory")
                except Exception as exc:  # noqa: BLE001
                    hard_failures.append(f"invalid sbom artifact: {_failure_cause(exc)}")

    return {
        "run": run,
        "hard_failures": hard_failures,
        "blockers": sorted(blockers),
        "gate_failures": gate_failures,
        "reports": reports,
    }


class StaleRunError(PipelineError):
    """Verified run head SHA does not match the current pull request head."""


def get_pr(client: GitHubClient, number: int) -> dict:
    pr = client.request("GET", f"/repos/{client.repo}/pulls/{number}")
    if not isinstance(pr, dict):
        raise PipelineError("invalid pull request response")
    return pr


def ensure_pr_head(client: GitHubClient, pr_number: int, expected_sha: str) -> dict:
    pr = get_pr(client, pr_number)
    current_sha = str((pr.get("head") or {}).get("sha") or "")
    if current_sha != expected_sha:
        raise StaleRunError("pull request head advanced past verified run")
    return pr


def resolve_pull_request_for_run(client: GitHubClient, policy: dict, run: dict) -> dict:
    """Resolve exactly one open PR for a verified pull_request run, including forks."""
    if run.get("event") != "pull_request":
        raise PipelineError("verified run is not a pull_request run")
    target_repo = str((run.get("repository") or {}).get("full_name") or "")
    source_repo = str((run.get("head_repository") or {}).get("full_name") or "")
    head_branch = str(run.get("head_branch") or "")
    head_sha = str(run.get("head_sha") or "")
    if target_repo != client.repo:
        raise PipelineError("verified run target repository mismatch")
    if not source_repo or not head_branch or not head_sha:
        raise PipelineError("verified run missing source repository, branch or head SHA")
    base_branch = str(policy.get("default_branch") or "main")
    quoted_base = urllib.parse.quote(base_branch, safe="")
    pulls = client.paginate(f"/repos/{client.repo}/pulls?state=open&base={quoted_base}")
    matches: list[dict] = []
    for pr in pulls:
        if not isinstance(pr, dict) or pr.get("state") != "open":
            continue
        base = pr.get("base") or {}
        head = pr.get("head") or {}
        base_repo = (base.get("repo") or {}).get("full_name")
        head_repo = (head.get("repo") or {}).get("full_name")
        if base.get("ref") != base_branch or base_repo != client.repo:
            continue
        if head.get("ref") != head_branch or head_repo != source_repo:
            continue
        matches.append(pr)
    if len(matches) != 1:
        raise PipelineError(f"verified run matched {len(matches)} open pull requests; expected exactly 1")
    pr = matches[0]
    if str((pr.get("head") or {}).get("sha") or "") != head_sha:
        raise StaleRunError("verified run head SHA does not match current pull request head")
    return pr


def find_latest_scan_run(client: GitHubClient, policy: dict, pr: dict) -> dict | None:
    ref = urllib.parse.quote(str(pr["head"]["ref"]), safe="")
    data = client.request(
        "GET",
        f"/repos/{client.repo}/actions/runs?event=pull_request&branch={ref}&per_page=100",
    )
    runs = data.get("workflow_runs") if isinstance(data, dict) else None
    if not isinstance(runs, list):
        return None
    head_sha = str((pr.get("head") or {}).get("sha") or "")
    head_ref = str((pr.get("head") or {}).get("ref") or "")
    head_repo = str(((pr.get("head") or {}).get("repo") or {}).get("full_name") or "")
    pr_number = pr.get("number")
    candidates: list[dict] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        if run.get("name") != policy["trusted_workflow"]["name"] or run.get("path") != policy["trusted_workflow"]["path"]:
            continue
        if run.get("status") != "completed" or run.get("event") != "pull_request":
            continue
        if str(run.get("head_sha") or "") != head_sha:
            continue
        if str(run.get("head_branch") or "") != head_ref:
            continue
        if str((run.get("head_repository") or {}).get("full_name") or "") != head_repo:
            continue
        if str((run.get("repository") or {}).get("full_name") or "") != client.repo:
            continue
        pull_requests = run.get("pull_requests") if isinstance(run.get("pull_requests"), list) else []
        numbers = [p.get("number") for p in pull_requests if isinstance(p, dict)]
        if numbers and pr_number not in numbers:
            continue
        candidates.append(run)
    if not candidates:
        return None
    candidates.sort(key=lambda r: (str(r.get("created_at") or ""), int(r.get("id") or 0)), reverse=True)
    return candidates[0]


def find_latest_push_scan_run(client: GitHubClient, policy: dict, branch: str | None = None) -> dict | None:
    """Find the latest completed Security Scan pushed to the current default branch HEAD."""
    target_branch = branch or str(policy.get("default_branch") or "main")
    quoted_branch = urllib.parse.quote(target_branch, safe="")
    try:
        branch_response = client.request(
            "GET",
            f"/repos/{client.repo}/branches/{quoted_branch}",
        )
    except PipelineError:
        return None
    head_sha = str(((branch_response or {}).get("commit") or {}).get("sha") or "")
    if not head_sha:
        return None
    data = client.request(
        "GET",
        f"/repos/{client.repo}/actions/runs?event=push&branch={quoted_branch}&per_page=100",
    )
    runs = data.get("workflow_runs") if isinstance(data, dict) else None
    if not isinstance(runs, list):
        return None
    candidates: list[dict] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        if run.get("name") != policy["trusted_workflow"]["name"] or run.get("path") != policy["trusted_workflow"]["path"]:
            continue
        if run.get("status") != "completed" or run.get("event") != "push":
            continue
        if str(run.get("head_sha") or "") != head_sha:
            continue
        if str(run.get("head_branch") or "") != target_branch:
            continue
        if str((run.get("repository") or {}).get("full_name") or "") != client.repo:
            continue
        if str((run.get("head_repository") or {}).get("full_name") or "") != client.repo:
            continue
        candidates.append(run)
    if not candidates:
        return None
    candidates.sort(key=lambda r: (str(r.get("created_at") or ""), int(r.get("id") or 0)), reverse=True)
    return candidates[0]


def reconcile_candidate_scan_runs(client: GitHubClient, policy: dict) -> list[dict]:
    """Return current-HEAD completed scan runs for open PRs and the default branch HEAD."""
    base_branch = str(policy.get("default_branch") or "main")
    quoted_base = urllib.parse.quote(base_branch, safe="")
    pulls = client.paginate(f"/repos/{client.repo}/pulls?state=open&base={quoted_base}")
    runs_by_id: dict[int, dict] = {}
    for item in pulls:
        if not isinstance(item, dict) or "number" not in item:
            continue
        pr = get_pr(client, int(item["number"]))
        if pr.get("state") != "open":
            continue
        run = find_latest_scan_run(client, policy, pr)
        if run is not None:
            runs_by_id[int(run.get("id") or 0)] = run
    push_run = find_latest_push_scan_run(client, policy, base_branch)
    if push_run is not None:
        runs_by_id[int(push_run.get("id") or 0)] = push_run
    return sorted(
        runs_by_id.values(),
        key=lambda r: (str(r.get("created_at") or ""), int(r.get("id") or 0)),
    )


def fetch_exception(client: GitHubClient, policy: dict, pr: dict) -> tuple[bool, object, list[str]]:
    try:
        raw = client.get_file_bytes(
            policy["break_glass"]["file"],
            pr["head"]["sha"],
            max_bytes=int(policy["break_glass"].get("max_json_bytes", 65536)),
        )
    except Exception as exc:  # noqa: BLE001
        return True, None, [f"break-glass file unreadable: {type(exc).__name__}"]
    if raw is None:
        return False, None, []
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return True, None, [f"break-glass JSON invalid: {type(exc).__name__}"]
    return True, data, []


def validate_exception(
    client: GitHubClient,
    policy: dict,
    pr: dict,
    blockers: list[str],
    exception: object,
    codeowners_rules: list[tuple[str, list[str]]],
    now,
) -> list[str]:
    errors: list[str] = []
    cfg = policy["break_glass"]
    if not isinstance(exception, dict):
        return ["break-glass file must be a JSON object"]
    allowed_keys = {"schema", "pull_request", "created_at", "expires_at", "critical_issue", "authorized_findings", "reason", "risk_acceptance"}
    unknown = set(exception.keys()) - allowed_keys
    if unknown:
        errors.append("break-glass file contains unknown fields")
    if exception.get("schema") != cfg["schema"]:
        errors.append("break-glass schema mismatch")
    if exception.get("pull_request") != pr["number"]:
        errors.append("break-glass pull_request mismatch")
    try:
        created_at = parse_iso(str(exception.get("created_at") or ""))
        expires_at = parse_iso(str(exception.get("expires_at") or ""))
    except Exception:  # noqa: BLE001
        errors.append("break-glass timestamps invalid")
        created_at = expires_at = None
    if created_at and expires_at:
        if expires_at <= created_at:
            errors.append("break-glass expiry is not after creation")
        max_lifetime = int(cfg.get("max_lifetime_hours", 24))
        if (expires_at - created_at).total_seconds() > max_lifetime * 3600:
            errors.append("break-glass exceeds maximum lifetime")
        if created_at > now + __import__("datetime").timedelta(minutes=5):
            errors.append("break-glass creation time is in the future")
        if expires_at <= now:
            errors.append("break-glass exception expired")
    authorized = exception.get("authorized_findings")
    if not isinstance(authorized, list) or not all(isinstance(x, str) and x.strip() for x in authorized):
        errors.append("break-glass authorized_findings invalid")
    elif len(set(authorized)) != len(authorized):
        errors.append("break-glass authorized_findings contains duplicates")
    elif set(authorized) != set(blockers):
        errors.append("break-glass findings do not exactly match current blockers")
    for field in ("reason", "risk_acceptance"):
        value = exception.get(field)
        if not isinstance(value, str) or not value.strip() or len(value) > 2000:
            errors.append(f"break-glass {field} invalid")
    issue_number = exception.get("critical_issue")
    if not isinstance(issue_number, int) or issue_number <= 0:
        errors.append("break-glass critical_issue invalid")
    else:
        try:
            issue = client.request("GET", f"/repos/{client.repo}/issues/{issue_number}")
            if not isinstance(issue, dict):
                raise PipelineError("invalid issue")
            if issue.get("pull_request"):
                errors.append("break-glass critical_issue is a pull request, not an issue")
            if issue.get("state") != "open":
                errors.append("break-glass CRITICAL issue is not open")
            labels = {str((lbl or {}).get("name") or "").lower() for lbl in (issue.get("labels") or []) if isinstance(lbl, dict)}
            if "security/critical" not in labels:
                errors.append("break-glass CRITICAL issue lacks security/critical label")
            body = str(issue.get("body") or "")
            if len(body) > 60000:
                errors.append("break-glass CRITICAL issue body too large")
            pr_marker = extract_body_marker(body, "critical")
            if pr_marker != f"pr-{pr['number']}":
                errors.append("break-glass CRITICAL issue does not reference this PR")
            issue_findings_raw = extract_body_marker(body, "findings")
            if issue_findings_raw is None:
                errors.append("break-glass CRITICAL issue lacks findings marker")
            else:
                try:
                    issue_findings = json.loads(issue_findings_raw)
                except Exception:  # noqa: BLE001
                    errors.append("break-glass CRITICAL issue findings marker invalid")
                else:
                    if not isinstance(issue_findings, list) or set(str(x) for x in issue_findings) != set(blockers):
                        errors.append("break-glass CRITICAL issue does not cover exact current findings")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"break-glass CRITICAL issue unverifiable: {type(exc).__name__}")

    # Fork restrictions.
    if pr["head"]["repo"]["full_name"] != client.repo:
        errors.append("fork pull requests cannot use break-glass")

    # Approvals.
    approvers = cfg.get("approvers", [])
    if len(approvers) != 2 or {a.get("login") for a in approvers} >= {None}:
        errors.append("break-glass approver policy malformed")
    try:
        api_limits = policy.get("api_limits") if isinstance(policy.get("api_limits"), dict) else {}
        validation_max_pages = max(1, int(api_limits.get("validation_max_pages", 2)))
        strict_paginate = getattr(client, "paginate_strict", None)
        if callable(strict_paginate):
            files = strict_paginate(
                f"/repos/{client.repo}/pulls/{pr['number']}/files", validation_max_pages
            )
            reviews = strict_paginate(
                f"/repos/{client.repo}/pulls/{pr['number']}/reviews", validation_max_pages
            )
        else:
            files = client.paginate(
                f"/repos/{client.repo}/pulls/{pr['number']}/files",
                max_pages=validation_max_pages,
            )
            reviews = client.paginate(
                f"/repos/{client.repo}/pulls/{pr['number']}/reviews",
                max_pages=validation_max_pages,
            )
        changed_paths = [str(item.get("filename") or "") for item in files if isinstance(item, dict)]
        if not changed_paths:
            errors.append("break-glass cannot verify CODEOWNERS over zero changed files")
        latest_by_user: dict[int, dict] = {}
        state_changing = {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}
        for review in reviews:
            if not isinstance(review, dict) or review.get("state") not in state_changing:
                continue
            user = review.get("user") or {}
            uid = user.get("id")
            if not isinstance(uid, int):
                continue
            key = (str(review.get("submitted_at") or ""), int(review.get("id") or 0))
            if uid not in latest_by_user or key > (
                str(latest_by_user[uid].get("submitted_at") or ""),
                int(latest_by_user[uid].get("id") or 0),
            ):
                latest_by_user[uid] = review
        author_id = (pr.get("user") or {}).get("id")
        seen_ids: set[int] = set()
        for approver in approvers:
            login = str(approver.get("login") or "")
            expected_id = int(approver.get("id") or 0)
            if expected_id in seen_ids:
                errors.append("break-glass approvers are not distinct")
            seen_ids.add(expected_id)
            try:
                user = client.request("GET", f"/users/{urllib.parse.quote(login)}")
                if not isinstance(user, dict) or int(user.get("id") or 0) != expected_id or str(user.get("login") or "").lower() != login.lower():
                    errors.append(f"break-glass approver identity mismatch for {login}")
            except Exception:  # noqa: BLE001
                errors.append(f"break-glass approver {login} unverifiable")
                continue
            if author_id == expected_id:
                errors.append("pull request author cannot approve break-glass")
            try:
                perm = client.request("GET", f"/repos/{client.repo}/collaborators/{urllib.parse.quote(login)}/permission")
                permission = str((perm or {}).get("permission") or "")
                role = str((perm or {}).get("role_name") or "")
                if permission not in ("admin", "maintain", "write") and role not in ("admin", "maintain", "write"):
                    errors.append(f"break-glass approver {login} lacks write access")
            except Exception:  # noqa: BLE001
                errors.append(f"break-glass collaborator permission unverifiable for {login}")
                continue
            for path in changed_paths:
                owners = {o.lower() for o in codeowners_for_path(codeowners_rules, path)}
                if login.lower() not in owners:
                    errors.append(f"break-glass approver {login} is not a CODEOWNERS owner for {path}")
                    break
            review = latest_by_user.get(expected_id)
            if not review:
                errors.append(f"break-glass approver {login} has no review")
                continue
            if review.get("state") != "APPROVED":
                errors.append(f"break-glass approver {login} latest review is not APPROVED")
            if review.get("commit_id") != pr["head"]["sha"]:
                errors.append(f"break-glass approver {login} approved a different commit")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"break-glass approvals unverifiable: {type(exc).__name__}")
    return errors


def statuses_for_sha(client: GitHubClient, sha: str, context: str) -> list[dict]:
    statuses = client.paginate(f"/repos/{client.repo}/commits/{sha}/statuses")
    found = [s for s in statuses if isinstance(s, dict) and s.get("context") == context]
    found.sort(key=lambda s: (str(s.get("created_at") or ""), int(s.get("id") or 0)))
    return found


def publish_status(
    client: GitHubClient,
    policy: dict,
    sha: str,
    state: str,
    description: str,
    target_url: str,
    *,
    pr_number: int | None,
    evaluation_started_at: str,
    only_if_changed: bool = False,
) -> str:
    context = policy["status_context"]
    if pr_number is not None:
        fresh_pr = get_pr(client, pr_number)
        if fresh_pr.get("state") != "open":
            return "closed_pr_skipped"
        if fresh_pr.get("head", {}).get("sha") != sha:
            return "stale_head_skipped"
    existing = statuses_for_sha(client, sha, context)
    if existing:
        latest = existing[-1]
        try:
            if parse_iso(str(latest.get("created_at") or "")) > parse_iso(evaluation_started_at):
                return "newer_status_skipped"
        except Exception:  # noqa: BLE001
            pass
        if only_if_changed and latest.get("state") == state:
            return "unchanged_skipped"
    client.request(
        "POST",
        f"/repos/{client.repo}/statuses/{sha}",
        {
            "state": state,
            "context": context,
            "description": sanitize_description(description),
            "target_url": target_url,
        },
        expected=(201,),
    )
    return "published"


def exception_fingerprint(exception: object) -> str:
    canonical = json.dumps(exception, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def break_glass_watchdog_key(pr_number: int, head_sha: str, expires_at: str, exception: object) -> str:
    payload = f"{pr_number}\n{head_sha}\n{expires_at}\n{exception_fingerprint(exception)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


ACTIVE_WATCHDOG_STATUSES = {"queued", "in_progress", "waiting", "pending", "requested"}
WATCHDOG_RUN_STATUSES = ACTIVE_WATCHDOG_STATUSES | {"completed"}
WATCHDOG_RUN_CONCLUSIONS = {
    "success",
    "failure",
    "neutral",
    "cancelled",
    "skipped",
    "timed_out",
    "action_required",
    "stale",
    "startup_failure",
}
WATCHDOG_TITLE_RE = re.compile(r"^Break-glass watchdog pr=([0-9]+) sha=([0-9a-f]{40}) key=([0-9a-f]{32}) chunk=([0-9]+)$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
KEY_RE = re.compile(r"^[0-9a-f]{32}$")
DIGITS_RE = re.compile(r"^[0-9]+$")


def watchdog_run_title(pr_number: int, head_sha: str, key: str, chunk: int) -> str:
    return f"Break-glass watchdog pr={int(pr_number)} sha={head_sha} key={key} chunk={int(chunk)}"


def parse_watchdog_run_title(title: object) -> dict | None:
    if not isinstance(title, str):
        return None
    match = WATCHDOG_TITLE_RE.match(title)
    if not match:
        return None
    return {
        "pr_number": int(match.group(1)),
        "head_sha": match.group(2),
        "watchdog_key": match.group(3),
        "chunk": int(match.group(4)),
    }


def validate_watchdog_descriptor(policy: dict, descriptor: object) -> dict:
    if not isinstance(descriptor, dict):
        raise PipelineError("invalid watchdog descriptor")
    max_chunks = int(policy["break_glass"]["watchdog"]["max_chunks"])
    pr_number = descriptor.get("pr_number")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise PipelineError("invalid watchdog pr_number")
    head_sha = descriptor.get("head_sha")
    if not isinstance(head_sha, str) or not SHA_RE.match(head_sha):
        raise PipelineError("invalid watchdog head_sha")
    expires_at = descriptor.get("expires_at")
    if not isinstance(expires_at, str):
        raise PipelineError("invalid watchdog expires_at")
    parse_iso(expires_at)
    watchdog_key = descriptor.get("watchdog_key")
    if not isinstance(watchdog_key, str) or not KEY_RE.match(watchdog_key):
        raise PipelineError("invalid watchdog_key")
    chunk = descriptor.get("chunk")
    if isinstance(chunk, bool) or not isinstance(chunk, int) or chunk < 1 or chunk > max_chunks:
        raise PipelineError("invalid watchdog chunk")
    return {
        "pr_number": pr_number,
        "head_sha": head_sha,
        "expires_at": expires_at,
        "watchdog_key": watchdog_key,
        "chunk": chunk,
    }


def watchdog_inventory_window_hours(policy: dict) -> float:
    """Relevant watchdog period: exception lifetime + max chain lifetime + documented margin."""
    cfg = policy["break_glass"]["watchdog"]
    max_lifetime_hours = float(policy["break_glass"].get("max_lifetime_hours", 24))
    max_active_hours = int(cfg.get("max_chunks", 1)) * int(cfg.get("max_chunk_minutes", 0)) / 60.0
    margin_hours = float(cfg.get("inventory_margin_hours", 2))
    return max_lifetime_hours + max_active_hours + margin_hours


def watchdog_inventory_window_start(policy: dict, now: datetime | None = None) -> datetime:
    base = now or utcnow()
    return base - timedelta(hours=watchdog_inventory_window_hours(policy))


def _watchdog_run_outside_inventory_window(policy: dict, run: object, window_start: datetime) -> bool:
    if not watchdog_run_record_complete(run):
        return False
    if str((run or {}).get("status") or "") in ACTIVE_WATCHDOG_STATUSES:
        return False
    try:
        created = parse_iso(str((run or {}).get("created_at") or ""))
    except PipelineError:
        return False
    return created < window_start


class InventoryQueryInconsistent(PipelineError):
    """Retryable per-query inconsistency; the whole query restarts from page 1."""


def _fetch_watchdog_inventory_query_once(
    client: GitHubClient,
    policy: dict,
    filters: list[tuple[str, str]],
    *,
    per_page: int = 100,
) -> list[dict]:
    cfg = policy["break_glass"]["watchdog"]
    workflow_file = str(cfg["workflow_file"])
    max_results = max(1, int(cfg.get("inventory_max_results", 200)))
    max_pages_cap = max(1, int(cfg.get("inventory_max_pages", 2)))
    max_pages = min(max_pages_cap, max(1, math.ceil(max_results / per_page)))
    collected: list[object] = []
    seen_ids: set[int] = set()
    expected_total: int | None = None
    for page in range(1, max_pages + 1):
        query = urllib.parse.urlencode(filters + [("per_page", str(per_page)), ("page", str(page))])
        data = client.request(
            "GET",
            f"/repos/{client.repo}/actions/workflows/{workflow_file}/runs?{query}",
        )
        if not isinstance(data, dict) or not isinstance(data.get("workflow_runs"), list):
            raise GitHubApiError(f"invalid watchdog runs response on page {page}")
        total_value = data.get("total_count")
        if isinstance(total_value, bool) or not isinstance(total_value, int) or total_value < 0:
            raise GitHubApiError(f"invalid watchdog runs response on page {page}")
        if total_value > max_results:
            raise PipelineError(
                f"watchdog runs inventory truncated: total_count {total_value} exceeds {max_results}"
            )
        if expected_total is None:
            expected_total = total_value
        elif total_value != expected_total:
            raise InventoryQueryInconsistent(
                f"watchdog runs inventory total_count changed on page {page}: expected {expected_total}, got {total_value}"
            )
        batch = data["workflow_runs"]
        for run in batch:
            run_id = run.get("id") if isinstance(run, dict) else None
            if isinstance(run_id, int) and not isinstance(run_id, bool) and run_id > 0:
                if run_id in seen_ids:
                    raise InventoryQueryInconsistent(
                        f"watchdog runs inventory duplicate run id {run_id} on page {page}"
                    )
                seen_ids.add(run_id)
            collected.append(run)
        if len(collected) > expected_total:
            raise InventoryQueryInconsistent(
                f"watchdog runs inventory count mismatch on page {page}: expected {expected_total}, got {len(collected)}"
            )
        if len(collected) == expected_total:
            return collected
        if not batch or len(batch) < per_page:
            raise InventoryQueryInconsistent(
                f"watchdog runs inventory count mismatch on page {page}: expected {expected_total}, got {len(collected)}"
            )
    raise PipelineError(f"watchdog runs inventory page limit exceeded ({max_pages} pages)")


def _fetch_watchdog_inventory_query(
    client: GitHubClient,
    policy: dict,
    filters: list[tuple[str, str]],
    *,
    per_page: int = 100,
) -> list[dict]:
    cfg = policy["break_glass"]["watchdog"]
    attempts = max(1, int(cfg.get("inventory_query_attempts", 2)))
    last_error = "watchdog runs inventory inconsistent"
    for _ in range(attempts):
        try:
            return _fetch_watchdog_inventory_query_once(client, policy, filters, per_page=per_page)
        except InventoryQueryInconsistent as exc:
            last_error = str(exc)
    raise PipelineError(last_error)


def _inventory_queries(
    policy: dict,
    window_start: datetime,
    *,
    include_status_queries: bool,
) -> list[list[tuple[str, str]]]:
    created_iso = window_start.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    queries: list[list[tuple[str, str]]] = [
        [("event", "workflow_dispatch"), ("created", f">={created_iso}")],
    ]
    if include_status_queries:
        for status in sorted(ACTIVE_WATCHDOG_STATUSES):
            queries.append([("event", "workflow_dispatch"), ("status", status)])
    return queries


def list_watchdog_runs(
    client: GitHubClient,
    policy: dict,
    *,
    raise_errors: bool = True,
    now: datetime | None = None,
    include_status_queries: bool = True,
) -> list[dict]:
    """Return the complete deduplicated watchdog inventory; every failure raises explicitly."""
    del raise_errors  # kept for call compatibility; failures are always explicit
    window_start = watchdog_inventory_window_start(policy, now)
    queries = _inventory_queries(
        policy, window_start, include_status_queries=include_status_queries
    )
    seen_ids: set[int] = set()
    collected: list[dict] = []
    for filters in queries:
        batch = _fetch_watchdog_inventory_query(client, policy, filters)
        for run in batch:
            run_id = run.get("id") if isinstance(run, dict) else None
            if isinstance(run_id, int) and not isinstance(run_id, bool) and run_id > 0:
                if run_id in seen_ids:
                    continue
                seen_ids.add(run_id)
            collected.append(run)
    return [
        run for run in collected if not _watchdog_run_outside_inventory_window(policy, run, window_start)
    ]


def watchdog_api_budget(policy: dict) -> dict:
    """Worst-case HTTP requests per operation and moving 60-minute peaks from real configuration."""
    cfg = policy["break_glass"]["watchdog"]
    bg = policy["break_glass"]
    api_limits = policy.get("api_limits") if isinstance(policy.get("api_limits"), dict) else {}
    transport = DEFAULT_REQUEST_RETRIES
    artifact_http = ARTIFACT_DOWNLOAD_HTTP_REQUESTS
    max_results = max(1, int(cfg.get("inventory_max_results", 200)))
    max_pages_cap = max(1, int(cfg.get("inventory_max_pages", 2)))
    pages_per_query = min(max_pages_cap, max(1, math.ceil(max_results / 100)))
    query_attempts = max(1, int(cfg.get("inventory_query_attempts", 2)))
    inventory_queries_all = 1 + len(ACTIVE_WATCHDOG_STATUSES)
    inventory_all_http = inventory_queries_all * pages_per_query * transport * query_attempts
    inventory_window_http = 1 * pages_per_query * transport * query_attempts
    resolve_http = 1 * transport
    verify_attempts = max(1, int(cfg.get("verify_attempts", 3)))
    confirm_attempts = max(1, int(cfg.get("confirm_attempts", 5)))
    per_poll = inventory_window_http
    snapshot_http = inventory_all_http
    per_dispatch = max(
        resolve_http + inventory_all_http + snapshot_http + transport + confirm_attempts * per_poll,
        resolve_http + verify_attempts * inventory_all_http,
        resolve_http + inventory_all_http + snapshot_http,
    )
    chain_dispatch = max(
        resolve_http
        + transport
        + inventory_all_http
        + snapshot_http
        + transport
        + confirm_attempts * per_poll,
        resolve_http + transport + verify_attempts * inventory_all_http,
    )
    reload_http = verify_attempts * 2 * transport
    jobs_pages = max(1, int(api_limits.get("scan_jobs_max_pages", 1)))
    artifacts_pages = max(1, int(api_limits.get("scan_artifacts_max_pages", 1)))
    validation_pages = max(1, int(api_limits.get("validation_max_pages", 2)))
    downloads = len(policy.get("required_jobs", [])) + len(policy.get("extra_artifacts", []))
    approvers = len(bg.get("approvers", []))
    eval_logical = (
        1  # find latest Security Scan run
        + 1  # verify trusted run
        + jobs_pages
        + artifacts_pages
        + 1  # break-glass file read
        + 1  # Issue
        + validation_pages  # PR files
        + validation_pages  # PR reviews
        + approvers * 2  # users + collaborator permissions
    )
    eval_attempt_http = eval_logical * transport + downloads * artifact_http
    eval_http = verify_attempts * eval_attempt_http
    duplicate_success = resolve_http + inventory_all_http
    duplicate_error = verify_attempts * (resolve_http + inventory_all_http)
    chunk_watch_http = max(
        duplicate_success + reload_http + eval_http + reload_http + eval_http,
        duplicate_error,
    )
    publish_status_http = (1 + 20 + 1) * transport
    publish_run_http = reload_http + eval_http + publish_status_http
    plan_http = eval_attempt_http + transport  # eval + get_pr
    workflow_plan_http = plan_http + (1 + 20) * transport  # + verify_run + PR pagination worst
    chunks = max(1, int(cfg.get("max_chunks", 1)))
    chain_hours = chunks * int(cfg.get("max_chunk_minutes", 0)) / 60.0
    full_chain_http = (
        per_dispatch
        + chunks * chunk_watch_http
        + (chunks - 1) * chain_dispatch
        + 2 * publish_run_http
    )
    final_revalidation_http = reload_http + eval_http
    next_chunk_start_http = duplicate_success + reload_http + eval_http
    peak_chain_tail = final_revalidation_http + chain_dispatch + next_chunk_start_http
    publish_revalidation_http = resolve_http + inventory_all_http
    publisher_run_http = workflow_plan_http + per_dispatch + publish_revalidation_http + publish_status_http
    peak_initial = publisher_run_http + next_chunk_start_http
    max_single = max(
        per_poll,
        per_dispatch,
        chain_dispatch,
        chunk_watch_http,
        publish_run_http,
        workflow_plan_http,
    )
    hourly_limit = max(1, int(cfg.get("api_hourly_limit", 1000)))
    reserve = max(0, int(cfg.get("api_reserve_requests", 200)))
    worst_peak = max(max_single, peak_chain_tail, peak_initial)
    return {
        "transport_attempts": transport,
        "artifact_http_requests": artifact_http,
        "inventory_queries_all": inventory_queries_all,
        "pages_per_query": pages_per_query,
        "query_attempts": query_attempts,
        "inventory_all_http": inventory_all_http,
        "inventory_window_http": inventory_window_http,
        "per_poll": per_poll,
        "per_dispatch": per_dispatch,
        "chain_dispatch": chain_dispatch,
        "per_chunk": chunk_watch_http,
        "publish_run": publish_run_http,
        "workflow_plan": workflow_plan_http,
        "final_revalidation": final_revalidation_http,
        "next_chunk_start": next_chunk_start_http,
        "peak_chain_tail": peak_chain_tail,
        "peak_initial": peak_initial,
        "worst_peak": worst_peak,
        "max_single": max_single,
        "full_chain_calls": full_chain_http,
        "chain_hours": chain_hours,
        "hourly_limit": hourly_limit,
        "reserve_requests": reserve,
        "margin_single_operation": hourly_limit - max_single,
        "available_for_other_workflows": hourly_limit - worst_peak - reserve,
    }


def watchdog_workflow_path(policy: dict) -> str:
    return f".github/workflows/{policy['break_glass']['watchdog']['workflow_file']}"


def resolve_watchdog_workflow_id(client: GitHubClient, policy: dict) -> tuple[int | None, str | None]:
    """Resolve the watchdog workflow id from the trusted path; unresolvable fails closed."""
    workflow_file = str(policy["break_glass"]["watchdog"]["workflow_file"])
    try:
        data = client.request("GET", f"/repos/{client.repo}/actions/workflows/{workflow_file}")
    except Exception as exc:  # noqa: BLE001
        return None, f"workflow_unresolvable: {type(exc).__name__}"
    if not isinstance(data, dict):
        return None, "workflow_unresolvable: invalid_response"
    workflow_id = data.get("id")
    if isinstance(workflow_id, bool) or not isinstance(workflow_id, int) or workflow_id <= 0:
        return None, "workflow_unresolvable: invalid_id"
    if str(data.get("path") or "") != watchdog_workflow_path(policy):
        return None, "workflow_unresolvable: path_mismatch"
    return workflow_id, None


def watchdog_run_record_complete(run: object) -> bool:
    """True only for a structurally complete, internally consistent API run record."""
    if not isinstance(run, dict):
        return False
    run_id = run.get("id")
    if isinstance(run_id, bool) or not isinstance(run_id, int) or run_id <= 0:
        return False
    status = run.get("status")
    if not isinstance(status, str) or status not in WATCHDOG_RUN_STATUSES:
        return False
    conclusion = run.get("conclusion")
    if status == "completed":
        if not isinstance(conclusion, str) or conclusion not in WATCHDOG_RUN_CONCLUSIONS:
            return False
    elif conclusion is not None:
        return False
    workflow_id = run.get("workflow_id")
    if isinstance(workflow_id, bool) or not isinstance(workflow_id, int) or workflow_id <= 0:
        return False
    for field in ("path", "event", "display_title"):
        if not isinstance(run.get(field), str) or not run.get(field):
            return False
    head_branch = run.get("head_branch")
    if not isinstance(head_branch, str) or not head_branch:
        return False
    created_at = run.get("created_at")
    if not isinstance(created_at, str) or not created_at:
        return False
    try:
        parse_iso(created_at)
    except PipelineError:
        return False
    repository = run.get("repository")
    if not isinstance(repository, dict):
        return False
    full_name = repository.get("full_name")
    if not isinstance(full_name, str) or not full_name:
        return False
    return True


def watchdog_run_identity(
    policy: dict,
    run: object,
    *,
    workflow_id: int,
    repo: str | None = None,
) -> dict | None:
    """Return exact pr/sha/key/chunk correlation for a watchdog run identity."""
    if not isinstance(run, dict):
        return None
    if isinstance(workflow_id, bool) or not isinstance(workflow_id, int) or workflow_id <= 0:
        return None
    cfg = policy["break_glass"]["watchdog"]
    run_workflow_id = run.get("workflow_id")
    if (
        isinstance(run_workflow_id, bool)
        or not isinstance(run_workflow_id, int)
        or run_workflow_id != workflow_id
    ):
        return None
    if str(run.get("path") or "") != watchdog_workflow_path(policy):
        return None
    if str(run.get("event") or "") != "workflow_dispatch":
        return None
    if str(run.get("head_branch") or "") != str(policy.get("default_branch") or "main"):
        return None
    if repo is not None and str((run.get("repository") or {}).get("full_name") or "") != repo:
        return None
    parsed = parse_watchdog_run_title(run.get("display_title"))
    if parsed is None:
        return None
    max_chunks = int(cfg["max_chunks"])
    if parsed["chunk"] < 1 or parsed["chunk"] > max_chunks:
        return None
    return parsed


def watchdog_run_visible(run: object) -> bool:
    if not isinstance(run, dict):
        return False
    run_id = run.get("id")
    if isinstance(run_id, bool) or not isinstance(run_id, int) or run_id <= 0:
        return False
    status = run.get("status")
    if not isinstance(status, str) or status not in WATCHDOG_RUN_STATUSES:
        return False
    conclusion = run.get("conclusion")
    if conclusion is not None and not isinstance(conclusion, str):
        return False
    return True


def watchdog_run_state(run: dict) -> tuple[str, str]:
    return str(run.get("status") or ""), str(run.get("conclusion") or "")


def watchdog_run_handled(run: dict) -> bool:
    status, conclusion = watchdog_run_state(run)
    return status in ACTIVE_WATCHDOG_STATUSES or (status == "completed" and conclusion == "success")


def list_validated_watchdog_runs(
    client: GitHubClient,
    policy: dict,
    *,
    workflow_id: int | None = None,
    include_status_queries: bool = True,
) -> tuple[list[dict], str | None]:
    """Return our watchdog runs; damaged API entries fail closed, complete foreign runs are ignored."""
    if workflow_id is None:
        workflow_id, resolve_error = resolve_watchdog_workflow_id(client, policy)
        if resolve_error is not None:
            return [], resolve_error
    try:
        runs = list_watchdog_runs(
            client,
            policy,
            raise_errors=True,
            include_status_queries=include_status_queries,
        )
    except Exception as exc:  # noqa: BLE001
        detail = str(exc).strip()
        if isinstance(exc, PipelineError) and detail:
            return [], f"runs_unreadable: {sanitize_description(detail)}"
        return [], f"runs_unreadable: {type(exc).__name__}"
    entries: list[dict] = []
    for run in runs:
        if not watchdog_run_record_complete(run):
            return [], "run_identity_incomplete"
        identity = watchdog_run_identity(policy, run, workflow_id=workflow_id, repo=client.repo)
        if identity is None:
            continue
        entries.append({"run": run, "identity": identity})
    return entries, None


def find_active_watchdog_run(
    client: GitHubClient,
    policy: dict,
    pr_number: int,
    head_sha: str,
    watchdog_key: str,
    *,
    chunk: int | None = None,
    workflow_id: int | None = None,
    raise_errors: bool = False,
) -> tuple[dict | None, str | None]:
    entries, error = list_validated_watchdog_runs(client, policy, workflow_id=workflow_id)
    if error is not None:
        if raise_errors:
            raise PipelineError(error)
        return None, error
    matches: list[dict] = []
    for entry in entries:
        run = entry["run"]
        parsed = entry["identity"]
        if str(run.get("status") or "") not in ACTIVE_WATCHDOG_STATUSES:
            continue
        if (
            parsed["pr_number"] == int(pr_number)
            and parsed["head_sha"] == str(head_sha)
            and parsed["watchdog_key"] == str(watchdog_key)
            and (chunk is None or parsed["chunk"] == int(chunk))
        ):
            matches.append(run)
    if not matches:
        return None, None
    matches.sort(key=lambda r: int(r.get("id") or 0), reverse=True)
    return matches[0], None


def find_handled_watchdog_run(
    client: GitHubClient,
    policy: dict,
    pr_number: int,
    head_sha: str,
    watchdog_key: str,
    chunk: int,
    *,
    workflow_id: int | None = None,
    raise_errors: bool = False,
) -> tuple[dict | None, str | None]:
    entries, error = list_validated_watchdog_runs(client, policy, workflow_id=workflow_id)
    if error is not None:
        if raise_errors:
            raise PipelineError(error)
        return None, error
    matches: list[dict] = []
    for entry in entries:
        run = entry["run"]
        parsed = entry["identity"]
        if (
            parsed["pr_number"] == int(pr_number)
            and parsed["head_sha"] == str(head_sha)
            and parsed["watchdog_key"] == str(watchdog_key)
            and parsed["chunk"] == int(chunk)
            and watchdog_run_handled(run)
        ):
            matches.append(run)
    if not matches:
        return None, None
    matches.sort(key=lambda r: int(r.get("id") or 0), reverse=True)
    return matches[0], None


def dispatch_and_confirm_watchdog(
    client: GitHubClient,
    policy: dict,
    descriptor: object,
    *,
    sleep_fn=None,
    max_attempts: int | None = None,
    allow_existing: bool = True,
    current_run_id: int | None = None,
    require_current_identity: bool = False,
) -> dict:
    sleep_fn = sleep_fn or time.sleep
    cfg = policy["break_glass"]["watchdog"]
    workflow_file = str(cfg["workflow_file"])
    default_branch = str(policy.get("default_branch") or "main")
    confirm_attempts = int(max_attempts if max_attempts is not None else cfg.get("confirm_attempts", 10))
    confirm_delay = float(cfg.get("confirm_delay_seconds", 2))
    verify_attempts = max(1, int(cfg.get("verify_attempts", 3)))
    verify_delay = float(cfg.get("verify_delay_seconds", 2))
    try:
        desc = validate_watchdog_descriptor(policy, descriptor)
    except PipelineError as exc:
        return {
            "confirmed": False,
            "existing": False,
            "run_id": None,
            "error": f"invalid_descriptor: {sanitize_description(str(exc))}",
        }
    result = {
        **desc,
        "title": watchdog_run_title(desc["pr_number"], desc["head_sha"], desc["watchdog_key"], desc["chunk"]),
        "confirmed": False,
        "existing": False,
        "run_id": None,
    }
    workflow_id, workflow_error = resolve_watchdog_workflow_id(client, policy)
    if workflow_error is not None:
        result["error"] = workflow_error
        return result
    if require_current_identity:
        if isinstance(current_run_id, bool) or not isinstance(current_run_id, int) or current_run_id <= 0:
            result["error"] = "current_run_unverified"
            return result
        current_run: object = None
        current_error: str | None = "current_run_unreadable"
        for attempt in range(verify_attempts):
            try:
                current_run = client.request("GET", f"/repos/{client.repo}/actions/runs/{current_run_id}")
                current_error = None
                break
            except Exception:  # noqa: BLE001
                if attempt < verify_attempts - 1:
                    sleep_fn(verify_delay)
        if current_error is not None:
            result["error"] = current_error
            return result
        current_identity = watchdog_run_identity(
            policy, current_run, workflow_id=workflow_id, repo=client.repo
        )
        if not watchdog_run_visible(current_run) or current_identity is None:
            result["error"] = "current_run_unverified"
            return result
        if (
            current_identity["pr_number"] != desc["pr_number"]
            or current_identity["head_sha"] != desc["head_sha"]
            or current_identity["watchdog_key"] != desc["watchdog_key"]
            or current_identity["chunk"] != desc["chunk"] - 1
        ):
            result["error"] = "current_run_unverified"
            return result
    if allow_existing:
        existing_run = None
        lookup_error = None
        for attempt in range(verify_attempts):
            existing_run, lookup_error = find_active_watchdog_run(
                client,
                policy,
                desc["pr_number"],
                desc["head_sha"],
                desc["watchdog_key"],
                workflow_id=workflow_id,
            )
            if lookup_error is None:
                break
            if attempt < verify_attempts - 1:
                sleep_fn(verify_delay)
        if lookup_error is not None:
            result["error"] = f"active_lookup_failed: {sanitize_description(lookup_error)}"
            return result
        if existing_run is not None:
            result.update(
                confirmed=True,
                existing=True,
                run_id=int(existing_run.get("id") or 0),
                title=str(existing_run.get("display_title") or result["title"]),
            )
            return result
    elif require_current_identity:
        existing_next = None
        lookup_error = None
        for attempt in range(verify_attempts):
            existing_next, lookup_error = find_handled_watchdog_run(
                client,
                policy,
                desc["pr_number"],
                desc["head_sha"],
                desc["watchdog_key"],
                desc["chunk"],
                workflow_id=workflow_id,
            )
            if lookup_error is None:
                break
            if attempt < verify_attempts - 1:
                sleep_fn(verify_delay)
        if lookup_error is not None:
            result["error"] = f"next_chunk_lookup_failed: {sanitize_description(lookup_error)}"
            return result
        if existing_next is not None:
            result.update(
                confirmed=True,
                existing=True,
                run_id=int(existing_next.get("id") or 0),
                title=str(existing_next.get("display_title") or result["title"]),
            )
            return result
    entries, snapshot_error = list_validated_watchdog_runs(
        client, policy, workflow_id=workflow_id
    )
    if snapshot_error is not None:
        result["error"] = f"existing_snapshot_failed: {sanitize_description(snapshot_error)}"
        return result
    existing_ids = {
        int(entry["run"]["id"])
        for entry in entries
        if (
            entry["identity"]["pr_number"] == desc["pr_number"]
            and entry["identity"]["head_sha"] == desc["head_sha"]
            and entry["identity"]["watchdog_key"] == desc["watchdog_key"]
            and entry["identity"]["chunk"] == desc["chunk"]
        )
    }
    payload = {
        "ref": default_branch,
        "inputs": {
            "pr_number": str(desc["pr_number"]),
            "head_sha": desc["head_sha"],
            "expires_at": desc["expires_at"],
            "watchdog_key": desc["watchdog_key"],
            "chunk": str(desc["chunk"]),
        },
    }
    try:
        client.request(
            "POST",
            f"/repos/{client.repo}/actions/workflows/{workflow_file}/dispatches",
            payload,
            expected=(204,),
        )
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"dispatch_failed: {sanitize_description(str(exc))}"
        return result
    last_error = "watchdog_run_not_visible"
    for attempt in range(max(1, confirm_attempts)):
        entries, lookup_error = list_validated_watchdog_runs(
            client,
            policy,
            workflow_id=workflow_id,
            include_status_queries=False,
        )
        if lookup_error is not None:
            if lookup_error.startswith("workflow_unresolvable"):
                last_error = "watchdog_workflow_unresolvable"
            elif lookup_error == "run_identity_incomplete":
                last_error = "watchdog_runs_unverifiable"
            else:
                last_error = "watchdog_runs_unreadable"
        else:
            for entry in entries:
                run = entry["run"]
                parsed = entry["identity"]
                if (
                    parsed["pr_number"] != desc["pr_number"]
                    or parsed["head_sha"] != desc["head_sha"]
                    or parsed["watchdog_key"] != desc["watchdog_key"]
                    or parsed["chunk"] != desc["chunk"]
                ):
                    continue
                if int(run["id"]) in existing_ids:
                    continue
                if not watchdog_run_handled(run):
                    continue
                result.update(
                    confirmed=True,
                    existing=False,
                    run_id=int(run["id"]),
                )
                return result
        if attempt < max(1, confirm_attempts) - 1:
            sleep_fn(confirm_delay)
    result["error"] = last_error
    return result


def evaluate_pr_decision(
    client: GitHubClient,
    policy: dict,
    pr: dict,
    run_id: int,
    evaluation_started_at: str,
    now=None,
    *,
    security_dir: Path | str,
) -> tuple[str, str, str, dict | None]:
    """Return (state, description, target_url, meta)."""
    now = now or utcnow()
    try:
        run = verify_run(client, policy, run_id)
        run_head = str(run.get("head_sha") or "")
        if run_head != str(pr["head"]["sha"]):
            raise StaleRunError("verified run head SHA does not match current pull request head")
        result = evaluate_source_run(client, policy, run_id, pr["head"]["sha"], security_dir=security_dir)
        source_url = str(run.get("html_url") or f"https://github.com/{client.repo}/actions/runs/{run_id}")
        hard_failures = list(result["hard_failures"])
        blockers = list(result["blockers"])
        gate_failures = list(result["gate_failures"])
        is_fork = pr["head"]["repo"]["full_name"] != client.repo
        has_exception, exception, exception_errors = fetch_exception(client, policy, pr)
        if hard_failures:
            return "failure", f"blocked: {hard_failures[0]}", source_url, None
        if is_fork:
            if has_exception:
                return "failure", "blocked: fork cannot use break-glass", source_url, None
            if blockers or gate_failures:
                return "failure", "blocked: fork pull request failed a scanner", source_url, None
            return "success", "security gate passed", source_url, None
        if has_exception:
            if exception_errors:
                return "failure", "blocked: invalid break-glass file", source_url, None
            # CODEOWNERS is read from the checked-out base branch (main), never from the PR.
            repo_root = Path(__file__).resolve().parents[2]
            codeowners_path = repo_root / policy["break_glass"]["codeowners_file"]
            if not codeowners_path.is_file():
                return "failure", "blocked: CODEOWNERS unreadable", source_url, None
            rules = parse_codeowners(codeowners_path.read_text(encoding="utf-8"))
            validation_errors = validate_exception(client, policy, pr, blockers, exception, rules, now)
            if validation_errors:
                return "failure", f"blocked: break-glass invalid ({validation_errors[0]})", source_url, None
            expires = str(exception.get("expires_at") or "")
            meta = {
                "break_glass_valid": True,
                "pr_number": int(pr["number"]),
                "head_sha": str(pr["head"]["sha"]),
                "expires_at": expires,
                "exception": exception,
                "watchdog_key": break_glass_watchdog_key(
                    int(pr["number"]), str(pr["head"]["sha"]), expires, exception
                ),
            }
            return "success", f"security gate passed via break-glass until {expires}", source_url, meta
        if blockers or gate_failures:
            return "failure", f"blocked: {len(blockers)} security finding(s) require break-glass", source_url, None
        return "success", "security gate passed", source_url, None
    except StaleRunError:
        raise
    except Exception as exc:  # noqa: BLE001
        return (
            "failure",
            f"blocked: policy evaluation failed ({type(exc).__name__})",
            f"https://github.com/{client.repo}/actions/runs/{run_id}",
            None,
        )


def evaluate_commit_decision(
    client: GitHubClient,
    policy: dict,
    run_id: int,
    commit_sha: str,
    security_dir: Path | str,
) -> tuple[str, str, str]:
    try:
        run = verify_run(client, policy, run_id)
        result = evaluate_source_run(client, policy, run_id, commit_sha, security_dir=security_dir)
        source_url = str(run.get("html_url") or f"https://github.com/{client.repo}/actions/runs/{run_id}")
        if result["hard_failures"]:
            return "failure", f"blocked: {result['hard_failures'][0]}", source_url
        if result["blockers"] or result["gate_failures"]:
            return "failure", f"blocked: {len(result['blockers'])} security finding(s)", source_url
        return "success", "security gate passed", source_url
    except Exception as exc:  # noqa: BLE001
        return "failure", f"blocked: policy evaluation failed ({type(exc).__name__})", f"https://github.com/{client.repo}/actions/runs/{run_id}"


def _make_pr_item(
    event_name: str,
    pr: dict,
    state: str,
    description: str,
    target_url: str,
    meta: dict | None,
    *,
    only_if_changed: bool,
) -> dict:
    break_glass = bool(state == "success" and isinstance(meta, dict) and meta.get("break_glass_valid"))
    descriptor = None
    if break_glass:
        descriptor = {
            "pr_number": int(meta["pr_number"]),
            "head_sha": str(meta["head_sha"]),
            "expires_at": str(meta["expires_at"]),
            "watchdog_key": str(meta["watchdog_key"]),
            "chunk": 1,
        }
    return {
        "kind": "decision",
        "event": event_name,
        "pr": int(pr["number"]),
        "sha": str(pr["head"]["sha"]),
        "state": state,
        "description": description,
        "target_url": target_url,
        "break_glass": break_glass,
        "descriptor": descriptor,
        "only_if_changed": bool(only_if_changed),
    }


def _policy_failure_item(
    client: GitHubClient,
    event_name: str,
    pr: dict,
    error_type: str,
    *,
    only_if_changed: bool,
) -> dict | None:
    head = pr.get("head") or {}
    sha = str(head.get("sha") or "")
    if not sha or pr.get("state") != "open":
        return None
    return {
        "kind": "decision",
        "event": event_name,
        "pr": int(pr["number"]),
        "sha": sha,
        "state": "failure",
        "description": f"blocked: policy evaluation failed ({error_type})",
        "target_url": f"https://github.com/{client.repo}/pull/{pr['number']}",
        "break_glass": False,
        "descriptor": None,
        "only_if_changed": bool(only_if_changed),
    }


def _evaluate_pr_item(
    client: GitHubClient,
    policy: dict,
    event_name: str,
    pr: dict,
    run_id: int | None,
    evaluation_started_at: str,
    *,
    only_if_changed: bool,
    security_dir: Path | str,
) -> dict:
    meta = None
    if run_id is None:
        state, description, target_url = (
            "failure",
            "blocked: missing Security Scan run for head",
            f"https://github.com/{client.repo}/pull/{pr['number']}",
        )
    else:
        state, description, target_url, meta = evaluate_pr_decision(
            client, policy, pr, run_id, evaluation_started_at, security_dir=security_dir
        )
    return _make_pr_item(
        event_name, pr, state, description, target_url, meta, only_if_changed=only_if_changed
    )


def build_plan(
    client: GitHubClient,
    policy: dict,
    event_name: str,
    event: dict,
    evaluation_started_at: str,
    security_dir: Path | str,
) -> dict:
    plan: dict = {
        "schema": "fleetsec.policy-plan.v1",
        "event": event_name,
        "items": [],
        "errors": [],
        "started_at": evaluation_started_at,
    }
    items: list[dict] = plan["items"]
    errors: list[str] = plan["errors"]
    if event_name == "workflow_run":
        try:
            wf = event.get("workflow_run") or {}
            run_id = int(wf.get("id") or 0)
            run = verify_run(client, policy, run_id)
            run_event = str(run.get("event") or "")
            if run_event == "pull_request":
                try:
                    pr = resolve_pull_request_for_run(client, policy, run)
                except StaleRunError:
                    items.append({"kind": "info", "event": event_name, "run": run_id, "publish": "stale_run_skipped"})
                    pr = None
                if pr is not None:
                    items.append(
                        _evaluate_pr_item(
                            client,
                            policy,
                            event_name,
                            pr,
                            run_id,
                            evaluation_started_at,
                            only_if_changed=False,
                            security_dir=security_dir,
                        )
                    )
            elif run_event in ("push", "schedule"):
                sha = str(run["head_sha"])
                state, description, target_url = evaluate_commit_decision(client, policy, run_id, sha, security_dir=security_dir)
                items.append(
                    {
                        "kind": "decision",
                        "event": event_name,
                        "pr": None,
                        "sha": sha,
                        "state": state,
                        "description": description,
                        "target_url": target_url,
                        "break_glass": False,
                        "descriptor": None,
                        "only_if_changed": False,
                    }
                )
            else:
                raise PipelineError("unsupported workflow_run event")
        except StaleRunError:
            items.append({"kind": "info", "event": event_name, "publish": "stale_run_skipped"})
        except Exception as exc:  # noqa: BLE001
            errors.append(f"workflow_run handler failed: {type(exc).__name__}: {sanitize_description(str(exc))}")
    elif event_name == "pull_request_review":
        pr = None
        try:
            pr_payload = event.get("pull_request") or {}
            pr = get_pr(client, int(pr_payload["number"]))
            if pr.get("state") != "open":
                items.append({"kind": "info", "event": event_name, "pr": pr["number"], "publish": "closed_pr_skipped"})
            else:
                run = find_latest_scan_run(client, policy, pr)
                items.append(
                    _evaluate_pr_item(
                        client,
                        policy,
                        event_name,
                        pr,
                        int(run["id"]) if run else None,
                        evaluation_started_at,
                        only_if_changed=False,
                        security_dir=security_dir,
                    )
                )
        except Exception as exc:  # noqa: BLE001
            error_text = f"{type(exc).__name__}: {sanitize_description(str(exc))[:160]}"
            errors.append(f"pull_request_review handler failed: {error_text}")
            failure_item = _policy_failure_item(
                client, event_name, pr, type(exc).__name__, only_if_changed=False
            ) if isinstance(pr, dict) else None
            if failure_item is not None:
                items.append(failure_item)
    elif event_name == "schedule":
        try:
            pulls = client.paginate(
                f"/repos/{client.repo}/pulls?state=open&base={policy.get('default_branch', 'main')}"
            )
        except Exception as exc:  # noqa: BLE001
            errors.append(f"schedule handler failed: {type(exc).__name__}: {sanitize_description(str(exc))[:160]}")
            pulls = []
        for item in pulls:
            if not isinstance(item, dict) or "number" not in item:
                continue
            pr_number = int(item["number"])
            pr = None
            try:
                pr = get_pr(client, pr_number)
                if pr.get("state") != "open":
                    continue
                run = find_latest_scan_run(client, policy, pr)
                items.append(
                    _evaluate_pr_item(
                        client,
                        policy,
                        event_name,
                        pr,
                        int(run["id"]) if run else None,
                        evaluation_started_at,
                        only_if_changed=True,
                        security_dir=security_dir,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                error_text = f"{type(exc).__name__}: {sanitize_description(str(exc))[:160]}"
                errors.append(f"schedule pr {pr_number} handler failed: {error_text}")
                failure_item = _policy_failure_item(
                    client, event_name, pr, type(exc).__name__, only_if_changed=True
                ) if isinstance(pr, dict) else None
                if failure_item is not None:
                    items.append(failure_item)
                else:
                    items.append(
                        {
                            "kind": "info",
                            "event": event_name,
                            "pr": pr_number,
                            "publish": "error",
                            "error": error_text,
                        }
                    )
                continue
    elif event_name == "workflow_dispatch":
        pr = None
        try:
            inputs = event.get("inputs") or {}
            pr_number = inputs.get("pr_number")
            if pr_number:
                pr = get_pr(client, int(pr_number))
                if pr.get("state") != "open":
                    items.append({"kind": "info", "event": event_name, "pr": pr["number"], "publish": "closed_pr_skipped"})
                else:
                    run = find_latest_scan_run(client, policy, pr)
                    items.append(
                        _evaluate_pr_item(
                            client,
                            policy,
                            event_name,
                            pr,
                            int(run["id"]) if run else None,
                            evaluation_started_at,
                            only_if_changed=True,
                            security_dir=security_dir,
                        )
                    )
            else:
                items.append({"kind": "info", "event": event_name, "publish": "no_pr_number_provided"})
        except Exception as exc:  # noqa: BLE001
            error_text = f"{type(exc).__name__}: {sanitize_description(str(exc))[:160]}"
            errors.append(f"workflow_dispatch handler failed: {error_text}")
            failure_item = _policy_failure_item(
                client, event_name, pr, type(exc).__name__, only_if_changed=True
            ) if isinstance(pr, dict) else None
            if failure_item is not None:
                items.append(failure_item)
    else:
        errors.append(f"unsupported event: {event_name}")
    return plan


def dispatch_plan_confirmations(client: GitHubClient, policy: dict, plan: dict, *, sleep_fn=None) -> list[dict]:
    confirmations: list[dict] = []
    for item in plan.get("items", []):
        if not isinstance(item, dict) or item.get("kind") != "decision":
            continue
        descriptor = item.get("descriptor")
        if not isinstance(descriptor, dict):
            continue
        try:
            confirmation = dispatch_and_confirm_watchdog(client, policy, descriptor, sleep_fn=sleep_fn)
        except Exception as exc:  # noqa: BLE001
            confirmation = {
                **descriptor,
                "confirmed": False,
                "existing": False,
                "run_id": None,
                "error": f"dispatch_exception: {type(exc).__name__}",
            }
        confirmations.append(confirmation)
    return confirmations


def publish_plan(client: GitHubClient, policy: dict, plan: dict, confirmations: list[dict]) -> dict:
    confirmations_by_key: dict[tuple[int, str, str, int], dict] = {}
    for confirmation in confirmations or []:
        if not isinstance(confirmation, dict):
            continue
        try:
            key = (
                int(confirmation.get("pr_number")),
                str(confirmation.get("head_sha")),
                str(confirmation.get("watchdog_key")),
                int(confirmation.get("chunk") or 1),
            )
        except (TypeError, ValueError):
            continue
        confirmations_by_key[key] = confirmation
    results: list[dict] = []
    errors: list[str] = []
    watchdog_dispatches: list[dict] = []
    evaluation_started_at = str(plan.get("started_at") or iso_now())
    for item in plan.get("items", []):
        if not isinstance(item, dict):
            continue
        if item.get("kind") != "decision":
            results.append({k: v for k, v in item.items() if k != "kind"})
            continue
        pr_number = item.get("pr")
        sha = str(item.get("sha") or "")
        state = str(item.get("state") or "failure")
        description = str(item.get("description") or "")
        target_url = str(item.get("target_url") or "")
        only_if_changed = bool(item.get("only_if_changed", False))
        descriptor = item.get("descriptor")
        watchdog_state = None
        if item.get("break_glass") and isinstance(descriptor, dict):
            try:
                normalized = validate_watchdog_descriptor(policy, descriptor)
            except PipelineError:
                normalized = descriptor
            descriptor = normalized
            watchdog_dispatches.append(descriptor)
            key = (
                int(descriptor["pr_number"]),
                str(descriptor["head_sha"]),
                str(descriptor["watchdog_key"]),
                int(descriptor.get("chunk") or 1),
            )
            confirmation = confirmations_by_key.get(key)
            active_run = None
            if isinstance(confirmation, dict) and confirmation.get("confirmed") is True:
                active_run, _err = find_active_watchdog_run(
                    client,
                    policy,
                    int(descriptor["pr_number"]),
                    str(descriptor["head_sha"]),
                    str(descriptor["watchdog_key"]),
                )
            if active_run is None:
                state = "failure"
                description = "blocked: break-glass watchdog not confirmed"
                watchdog_state = "not_confirmed"
            else:
                watchdog_state = "already_active" if confirmation.get("existing") else "dispatch_required"
        entry: dict = {
            "event": item.get("event"),
            "sha": sha,
            "state": state,
            "publish": None,
        }
        if pr_number is not None:
            entry["pr"] = pr_number
        if watchdog_state is not None:
            entry["watchdog"] = watchdog_state
        try:
            outcome = publish_status(
                client,
                policy,
                sha,
                state,
                description,
                target_url,
                pr_number=pr_number,
                evaluation_started_at=evaluation_started_at,
                only_if_changed=only_if_changed,
            )
            entry["publish"] = outcome
        except Exception as exc:  # noqa: BLE001
            entry["publish"] = "error"
            entry["error"] = type(exc).__name__
            errors.append(
                f"{item.get('event')} handler failed: {type(exc).__name__}: {sanitize_description(str(exc))}"
            )
        results.append(entry)
    return {"results": results, "errors": errors, "watchdog_dispatches": watchdog_dispatches}


def _load_plan(args) -> tuple[dict | None, list[str]]:
    raw = os.environ.get("POLICY_PLAN", "")
    if getattr(args, "plan_file", None):
        raw = Path(args.plan_file).read_text(encoding="utf-8")
    if not raw.strip():
        return None, ["policy plan missing"]
    try:
        plan = json.loads(raw)
    except Exception as exc:  # noqa: BLE001
        return None, [f"policy plan invalid JSON: {type(exc).__name__}"]
    if not isinstance(plan, dict) or plan.get("schema") != "fleetsec.policy-plan.v1" or not isinstance(plan.get("items"), list):
        return None, ["policy plan schema invalid"]
    return plan, []


def _confirmation_errors(confirmations: list[dict] | None) -> list[str]:
    errors: list[str] = []
    for item in confirmations or []:
        if not isinstance(item, dict):
            errors.append("watchdog confirmation entry invalid")
            continue
        if item.get("confirmed") is not True:
            pr_number = item.get("pr_number")
            detail = sanitize_description(str(item.get("error") or "not confirmed"))
            errors.append(f"watchdog confirmation failed for PR {pr_number}: {detail}")
    return errors


def _load_confirmations(args) -> tuple[list[dict], list[str]]:
    raw = os.environ.get("POLICY_CONFIRMATIONS", "")
    if getattr(args, "confirmations_file", None):
        raw = Path(args.confirmations_file).read_text(encoding="utf-8")
    if not raw.strip():
        return [], []
    try:
        data = json.loads(raw)
    except Exception as exc:  # noqa: BLE001
        return [], [f"policy confirmations invalid JSON: {type(exc).__name__}"]
    if isinstance(data, dict) and isinstance(data.get("confirmations"), list):
        data = data["confirmations"]
    if not isinstance(data, list):
        return [], ["policy confirmations must be a JSON list"]
    return data, []


def _emit_plan_errors(errors: list[str]) -> None:
    if not errors:
        return
    for error in errors:
        print(f"::warning title=Security policy plan error::{sanitize_description(str(error))}")
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as handle:
                handle.write("## Security policy plan errors\n\n")
                for error in errors:
                    handle.write(f"- {sanitize_description(str(error))}\n")
        except Exception:  # noqa: BLE001
            pass


def _write_github_output(path: str | None, values: dict[str, str]) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            text = str(value).replace("\r", " ").replace("\n", " ").strip()
            handle.write(f"{key}={text}\n")


def main(argv: list[str] | None = None, client: GitHubClient | None = None, sleep_fn=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("flow", "plan", "dispatch", "publish"), default="flow")
    parser.add_argument("--security-dir", default=".github/security")
    parser.add_argument("--output-path", default=None)
    parser.add_argument("--github-output", default=None)
    parser.add_argument("--plan-file", default=None)
    parser.add_argument("--confirmations-file", default=None)
    args = parser.parse_args(argv)
    repo_root = Path(__file__).resolve().parents[2]
    security_dir = Path(args.security_dir)
    if not security_dir.is_absolute():
        security_dir = repo_root / security_dir
    policy = load_policy(security_dir)
    client = client or GitHubClient()

    if args.mode == "dispatch":
        plan, load_errors = _load_plan(args)
        if plan is None:
            result = {"schema": "fleetsec.policy-confirmations.v1", "confirmations": [], "errors": load_errors, "finished_at": iso_now()}
            output_path = Path(args.output_path) if args.output_path else repo_root / "policy-confirmations.json"
            atomic_write_json(output_path, result)
            print(json.dumps(result, ensure_ascii=False))
            return 1
        confirmations = dispatch_plan_confirmations(client, policy, plan, sleep_fn=sleep_fn)
        result = {
            "schema": "fleetsec.policy-confirmations.v1",
            "confirmations": confirmations,
            "errors": [],
            "finished_at": iso_now(),
        }
        output_path = Path(args.output_path) if args.output_path else repo_root / "policy-confirmations.json"
        atomic_write_json(output_path, result)
        _write_github_output(
            args.github_output,
            {"policy_confirmations": json.dumps(confirmations, separators=(",", ":"), ensure_ascii=True)},
        )
        print(json.dumps(result, ensure_ascii=False))
        return 0

    if args.mode == "publish":
        plan, load_errors = _load_plan(args)
        confirmations, confirmation_errors = _load_confirmations(args)
        if plan is None:
            result = {"schema": "fleetsec.policy-publish.v1", "event": None, "results": [], "errors": load_errors, "watchdog_dispatches": [], "finished_at": iso_now()}
            output_path = Path(args.output_path) if args.output_path else repo_root / "policy-publish-result.json"
            atomic_write_json(output_path, result)
            print(json.dumps(result, ensure_ascii=False))
            return 1
        published = publish_plan(client, policy, plan, confirmations)
        errors = (
            list(plan.get("errors", []))
            + list(load_errors)
            + list(confirmation_errors)
            + _confirmation_errors(confirmations)
            + list(published["errors"])
        )
        result = {
            "schema": "fleetsec.policy-publish.v1",
            "event": plan.get("event"),
            "results": published["results"],
            "errors": errors,
            "watchdog_dispatches": published["watchdog_dispatches"],
            "finished_at": iso_now(),
        }
        output_path = Path(args.output_path) if args.output_path else repo_root / "policy-publish-result.json"
        atomic_write_json(output_path, result)
        print(
            json.dumps(
                {
                    "event": result["event"],
                    "results": result["results"],
                    "errors": errors,
                    "watchdog_dispatches": result["watchdog_dispatches"],
                },
                ensure_ascii=False,
            )
        )
        return 1 if errors else 0

    event_name, event = load_event()
    evaluation_started_at = iso_now()
    plan = build_plan(client, policy, event_name, event, evaluation_started_at, security_dir=security_dir)
    if args.mode == "plan":
        output_path = Path(args.output_path) if args.output_path else repo_root / "policy-plan.json"
        atomic_write_json(output_path, plan)
        descriptors = [
            item.get("descriptor")
            for item in plan.get("items", [])
            if isinstance(item, dict) and item.get("kind") == "decision" and isinstance(item.get("descriptor"), dict)
        ]
        _write_github_output(
            args.github_output,
            {
                "policy_plan": json.dumps(plan, separators=(",", ":"), ensure_ascii=True),
                "has_watchdog": "true" if descriptors else "false",
            },
        )
        _emit_plan_errors(list(plan.get("errors", [])))
        print(json.dumps({"event": event_name, "items": len(plan["items"]), "errors": plan["errors"], "watchdog_descriptors": len(descriptors)}, ensure_ascii=False))
        return 0

    confirmations = dispatch_plan_confirmations(client, policy, plan, sleep_fn=sleep_fn)
    published = publish_plan(client, policy, plan, confirmations)
    errors = list(plan.get("errors", [])) + _confirmation_errors(confirmations) + list(published["errors"])
    output = {
        "schema": "fleetsec.policy-publish.v1",
        "event": event_name,
        "results": published["results"],
        "errors": errors,
        "watchdog_dispatches": published["watchdog_dispatches"],
        "finished_at": iso_now(),
    }
    output_path = Path(args.output_path) if args.output_path else repo_root / "policy-publish-result.json"
    atomic_write_json(output_path, output)
    _write_github_output(
        args.github_output,
        {"watchdog_dispatches": json.dumps(published["watchdog_dispatches"], separators=(",", ":"), ensure_ascii=True)},
    )
    print(
        json.dumps(
            {
                "event": event_name,
                "results": published["results"],
                "errors": errors,
                "watchdog_dispatches": published["watchdog_dispatches"],
            },
            ensure_ascii=False,
        )
    )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
