#!/usr/bin/env python3
"""Trusted security-policy publisher: reads code/config from main and publishes commit status."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import (  # noqa: E402
    GitHubClient,
    PipelineError,
    atomic_write_json,
    iso_now,
    load_policy,
    parse_iso,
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


def load_event() -> tuple[str, dict]:
    path = os.environ.get("GITHUB_EVENT_PATH", "")
    if not path or not Path(path).is_file():
        raise PipelineError("GITHUB_EVENT_PATH missing")
    event = json.loads(Path(path).read_text(encoding="utf-8"))
    name = os.environ.get("EVENT_NAME") or os.environ.get("GITHUB_EVENT_NAME") or ""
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


def list_run_jobs(client: GitHubClient, run_id: int) -> list[dict]:
    jobs: list[dict] = []
    for page in range(1, 11):
        data = client.request(
            "GET",
            f"/repos/{client.repo}/actions/runs/{run_id}/jobs?per_page=100&page={page}",
        )
        batch = data.get("jobs") if isinstance(data, dict) else None
        if not isinstance(batch, list):
            raise PipelineError("invalid jobs response")
        jobs.extend(batch)
        if len(batch) < 100:
            break
    return jobs


def list_run_artifacts(client: GitHubClient, run_id: int) -> list[dict]:
    artifacts: list[dict] = []
    for page in range(1, 11):
        data = client.request(
            "GET",
            f"/repos/{client.repo}/actions/runs/{run_id}/artifacts?per_page=100&page={page}",
        )
        batch = data.get("artifacts") if isinstance(data, dict) else None
        if not isinstance(batch, list):
            raise PipelineError("invalid artifacts response")
        artifacts.extend(batch)
        if len(batch) < 100:
            break
    return artifacts


def evaluate_source_run(
    client: GitHubClient,
    policy: dict,
    run_id: int,
    target_commit: str,
) -> dict:
    run = verify_run(client, policy, run_id)
    jobs = list_run_jobs(client, run_id)
    artifacts = list_run_artifacts(client, run_id)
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
            validate_trusted_report(job_policy, report, target_commit, policy)
        except Exception as exc:  # noqa: BLE001
            hard_failures.append(f"invalid report for {job_name}: {type(exc).__name__}")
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
                    hard_failures.append(f"invalid sbom artifact: {type(exc).__name__}")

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
        files = client.paginate(f"/repos/{client.repo}/pulls/{pr['number']}/files")
        changed_paths = [str(item.get("filename") or "") for item in files if isinstance(item, dict)]
        if not changed_paths:
            errors.append("break-glass cannot verify CODEOWNERS over zero changed files")
        reviews = client.paginate(f"/repos/{client.repo}/pulls/{pr['number']}/reviews")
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
            except Exception as exc:  # noqa: BLE001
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
            except Exception as exc:  # noqa: BLE001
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


def watchdog_run_title(key: str, chunk: int) -> str:
    return f"Break-glass watchdog {key} chunk {chunk}"


def list_watchdog_runs(client: GitHubClient, policy: dict) -> list[dict]:
    workflow_file = str(policy["break_glass"]["watchdog"]["workflow_file"])
    try:
        data = client.request(
            "GET",
            f"/repos/{client.repo}/actions/workflows/{workflow_file}/runs?event=workflow_dispatch&per_page=100",
        )
    except Exception:  # noqa: BLE001
        return []
    if not isinstance(data, dict):
        return []
    runs = data.get("workflow_runs")
    if not isinstance(runs, list):
        return []
    return runs


def watchdog_active(client: GitHubClient, policy: dict, key: str) -> bool:
    active_states = {"queued", "in_progress", "waiting", "pending", "requested", "action_required"}
    prefix = f"Break-glass watchdog {key} "
    for run in list_watchdog_runs(client, policy):
        if not isinstance(run, dict):
            continue
        if str(run.get("status") or "") not in active_states:
            continue
        if str(run.get("display_title") or "").startswith(prefix):
            return True
    return False


def record_watchdog_dispatch(
    client: GitHubClient,
    policy: dict,
    meta: dict | None,
    outcome: str,
    result: dict,
    watchdog_dispatches: list[dict],
) -> None:
    if not isinstance(meta, dict) or outcome not in ("published", "unchanged_skipped"):
        return
    key = str(meta["watchdog_key"])
    if watchdog_active(client, policy, key):
        result["watchdog"] = "already_active"
        return
    watchdog_dispatches.append(
        {
            "pr_number": int(meta["pr_number"]),
            "head_sha": str(meta["head_sha"]),
            "expires_at": str(meta["expires_at"]),
            "watchdog_key": key,
            "chunk": 1,
        }
    )
    result["watchdog"] = "dispatch_required"


def evaluate_pr_decision(
    client: GitHubClient,
    policy: dict,
    pr: dict,
    run_id: int,
    evaluation_started_at: str,
    now=None,
) -> tuple[str, str, str, dict | None]:
    """Return (state, description, target_url, meta)."""
    now = now or utcnow()
    try:
        run = verify_run(client, policy, run_id)
        run_head = str(run.get("head_sha") or "")
        if run_head != str(pr["head"]["sha"]):
            raise StaleRunError("verified run head SHA does not match current pull request head")
        result = evaluate_source_run(client, policy, run_id, pr["head"]["sha"])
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
) -> tuple[str, str, str]:
    try:
        run = verify_run(client, policy, run_id)
        result = evaluate_source_run(client, policy, run_id, commit_sha)
        source_url = str(run.get("html_url") or f"https://github.com/{client.repo}/actions/runs/{run_id}")
        if result["hard_failures"]:
            return "failure", f"blocked: {result['hard_failures'][0]}", source_url
        if result["blockers"] or result["gate_failures"]:
            return "failure", f"blocked: {len(result['blockers'])} security finding(s)", source_url
        return "success", "security gate passed", source_url
    except Exception as exc:  # noqa: BLE001
        return "failure", f"blocked: policy evaluation failed ({type(exc).__name__})", f"https://github.com/{client.repo}/actions/runs/{run_id}"


def main(argv: list[str] | None = None, client: GitHubClient | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", default=".github/security")
    parser.add_argument("--output-path", default=None)
    parser.add_argument("--github-output", default=None)
    args = parser.parse_args(argv)
    repo_root = Path(__file__).resolve().parents[2]
    security_dir = Path(args.security_dir)
    if not security_dir.is_absolute():
        security_dir = repo_root / security_dir
    policy = load_policy(security_dir)
    client = client or GitHubClient()
    event_name, event = load_event()
    evaluation_started_at = iso_now()
    errors: list[str] = []
    results: list[dict] = []
    watchdog_dispatches: list[dict] = []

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
                    results.append({"event": event_name, "run": run_id, "publish": "stale_run_skipped"})
                    pr = None
                if pr is not None:
                    pr_number = int(pr["number"])
                    state, description, target_url, meta = evaluate_pr_decision(
                        client, policy, pr, run_id, evaluation_started_at
                    )
                    outcome = publish_status(
                        client,
                        policy,
                        pr["head"]["sha"],
                        state,
                        description,
                        target_url,
                        pr_number=pr_number,
                        evaluation_started_at=evaluation_started_at,
                    )
                    result_entry = {
                        "event": event_name,
                        "pr": pr_number,
                        "sha": pr["head"]["sha"],
                        "state": state,
                        "publish": outcome,
                    }
                    record_watchdog_dispatch(client, policy, meta, outcome, result_entry, watchdog_dispatches)
                    results.append(result_entry)
            elif run_event in ("push", "schedule"):
                sha = str(run["head_sha"])
                state, description, target_url = evaluate_commit_decision(client, policy, run_id, sha)
                outcome = publish_status(
                    client,
                    policy,
                    sha,
                    state,
                    description,
                    target_url,
                    pr_number=None,
                    evaluation_started_at=evaluation_started_at,
                )
                results.append({"event": event_name, "sha": sha, "state": state, "publish": outcome})
            else:
                raise PipelineError("unsupported workflow_run event")
        except StaleRunError:
            results.append({"event": event_name, "publish": "stale_run_skipped"})
        except Exception as exc:  # noqa: BLE001
            errors.append(f"workflow_run handler failed: {type(exc).__name__}: {sanitize_description(str(exc))}")
    elif event_name == "pull_request_review":
        try:
            pr_payload = event.get("pull_request") or {}
            pr = get_pr(client, int(pr_payload["number"]))
            if pr.get("state") != "open":
                results.append({"event": event_name, "pr": pr["number"], "publish": "closed_pr_skipped"})
            else:
                run = find_latest_scan_run(client, policy, pr)
                meta = None
                if run is None:
                    state, description, target_url = (
                        "failure",
                        "blocked: missing Security Scan run for head",
                        f"https://github.com/{client.repo}/pull/{pr['number']}",
                    )
                else:
                    state, description, target_url, meta = evaluate_pr_decision(
                        client, policy, pr, int(run["id"]), evaluation_started_at
                    )
                outcome = publish_status(
                    client,
                    policy,
                    pr["head"]["sha"],
                    state,
                    description,
                    target_url,
                    pr_number=pr["number"],
                    evaluation_started_at=evaluation_started_at,
                )
                result_entry = {
                    "event": event_name,
                    "pr": pr["number"],
                    "sha": pr["head"]["sha"],
                    "state": state,
                    "publish": outcome,
                }
                record_watchdog_dispatch(client, policy, meta, outcome, result_entry, watchdog_dispatches)
                results.append(result_entry)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"pull_request_review handler failed: {type(exc).__name__}: {str(exc)[:160]}")
    elif event_name == "schedule":
        try:
            pulls = client.paginate(f"/repos/{client.repo}/pulls?state=open&base={policy.get('default_branch', 'main')}")
            for item in pulls:
                if not isinstance(item, dict) or "number" not in item:
                    continue
                pr = get_pr(client, int(item["number"]))
                if pr.get("state") != "open":
                    continue
                run = find_latest_scan_run(client, policy, pr)
                meta = None
                if run is None:
                    state, description, target_url = (
                        "failure",
                        "blocked: missing Security Scan run for head",
                        f"https://github.com/{client.repo}/pull/{pr['number']}",
                    )
                else:
                    state, description, target_url, meta = evaluate_pr_decision(
                        client, policy, pr, int(run["id"]), evaluation_started_at
                    )
                outcome = publish_status(
                    client,
                    policy,
                    pr["head"]["sha"],
                    state,
                    description,
                    target_url,
                    pr_number=pr["number"],
                    evaluation_started_at=evaluation_started_at,
                    only_if_changed=True,
                )
                result_entry = {
                    "event": event_name,
                    "pr": pr["number"],
                    "sha": pr["head"]["sha"],
                    "state": state,
                    "publish": outcome,
                }
                record_watchdog_dispatch(client, policy, meta, outcome, result_entry, watchdog_dispatches)
                results.append(result_entry)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"schedule handler failed: {type(exc).__name__}: {str(exc)[:160]}")
    elif event_name == "workflow_dispatch":
        try:
            inputs = event.get("inputs") or {}
            pr_number = inputs.get("pr_number")
            if pr_number:
                pr = get_pr(client, int(pr_number))
                run = find_latest_scan_run(client, policy, pr)
                meta = None
                if run is None:
                    state, description, target_url = "failure", "blocked: missing Security Scan run for head", f"https://github.com/{client.repo}/pull/{pr['number']}"
                else:
                    state, description, target_url, meta = evaluate_pr_decision(
                        client, policy, pr, int(run["id"]), evaluation_started_at
                    )
                outcome = publish_status(
                    client,
                    policy,
                    pr["head"]["sha"],
                    state,
                    description,
                    target_url,
                    pr_number=pr["number"],
                    evaluation_started_at=evaluation_started_at,
                    only_if_changed=True,
                )
                result_entry = {
                    "event": event_name,
                    "pr": pr["number"],
                    "sha": pr["head"]["sha"],
                    "state": state,
                    "publish": outcome,
                }
                record_watchdog_dispatch(client, policy, meta, outcome, result_entry, watchdog_dispatches)
                results.append(result_entry)
            else:
                results.append({"event": event_name, "publish": "no_pr_number_provided"})
        except Exception as exc:  # noqa: BLE001
            errors.append(f"workflow_dispatch handler failed: {type(exc).__name__}: {str(exc)[:160]}")
    else:
        errors.append(f"unsupported event: {event_name}")

    output = {
        "schema": "fleetsec.policy-publish.v1",
        "event": event_name,
        "results": results,
        "errors": errors,
        "watchdog_dispatches": watchdog_dispatches,
        "finished_at": iso_now(),
    }
    output_path = Path(args.output_path) if args.output_path else repo_root / "policy-publish-result.json"
    atomic_write_json(output_path, output)
    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as handle:
            handle.write(f"watchdog_dispatches={json.dumps(watchdog_dispatches, separators=(',', ':'))}\n")
    print(
        json.dumps(
            {
                "event": event_name,
                "results": results,
                "errors": errors,
                "watchdog_dispatches": watchdog_dispatches,
            },
            ensure_ascii=False,
        )
    )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
