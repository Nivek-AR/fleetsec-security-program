#!/usr/bin/env python3
"""Publish or update the automatic CRITICAL issue for blocked findings/break-glass."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import GitHubClient, PipelineError, load_policy, sanitize_markdown, sanitize_text  # noqa: E402
from evaluate_core import json_compact  # noqa: E402
from publish_medium_issues import _fresh_guard, ensure_label, list_labeled_issues, publisher_lock  # noqa: E402
from publish_policy import (  # noqa: E402
    StaleRunError,
    load_event,
    reconcile_candidate_scan_runs,
    resolve_pull_request_for_run,
    verify_run,
)


def collect_blockers(
    client: GitHubClient,
    policy: dict,
    run_id: int,
    target_sha: str,
    security_dir: Path | str,
) -> list[dict]:
    from evaluate_core import validate_trusted_report
    from publish_policy import extract_report_from_artifact_zip_bytes, list_run_artifacts

    artifacts = list_run_artifacts(client, run_id)
    by_name: dict[str, list[dict]] = {}
    for artifact in artifacts:
        if isinstance(artifact, dict):
            by_name.setdefault(str(artifact.get("name") or ""), []).append(artifact)
    blocking_findings: list[dict] = []
    seen: set[str] = set()
    for job_policy in policy["required_jobs"]:
        if not job_policy.get("allow_break_glass"):
            continue
        artifact_name = job_policy["artifact"]
        matches = by_name.get(artifact_name, [])
        if len(matches) != 1 or matches[0].get("expired"):
            continue
        try:
            zip_bytes = client.download_artifact_zip(int(matches[0]["id"]))
            report = extract_report_from_artifact_zip_bytes(zip_bytes, "report.json")
            validate_trusted_report(job_policy, report, target_sha, policy, security_dir=security_dir)
        except Exception:  # noqa: BLE001
            continue
        blocker_ids = set(str(x) for x in report.get("blocking", []))
        for finding in report.get("findings", []):
            if isinstance(finding, dict) and str(finding.get("id")) in blocker_ids:
                fid = str(finding["id"])
                if fid not in seen:
                    seen.add(fid)
                    blocking_findings.append(finding)
    return blocking_findings


def publish_critical_issue(
    client: GitHubClient,
    policy: dict,
    run_id: int,
    target_sha: str,
    pr_number: int | None,
    blockers: list[dict],
    *,
    lock_path: str | Path | None = None,
) -> dict | None:
    if not blockers:
        return None
    finding_ids = sorted({str(f["id"]) for f in blockers})
    marker_pr = f"<!-- fleetsec-security:critical:pr-{pr_number} -->" if pr_number is not None else f"<!-- fleetsec-security:critical:commit-{target_sha[:12]} -->"
    marker_findings = f"<!-- fleetsec-security:findings:{json_compact(finding_ids)} -->"
    title_target = f"PR #{pr_number}" if pr_number is not None else f"commit {target_sha[:12]}"
    title = sanitize_text(f"[SECURITY][CRITICAL] {title_target}: blocking findings require break-glass", 120)
    lines = [
        marker_pr,
        marker_findings,
        "## FleetSec CRITICAL security gate blockers",
        "",
        f"- **Target:** {title_target}",
        f"- **Findings ({len(finding_ids)}):**",
    ]
    for finding in blockers:
        lines.append(
            f"  - `{finding['id']}` — {sanitize_text(finding.get('scanner'), 40)} "
            f"{sanitize_text(finding.get('severity'), 20)} {sanitize_markdown(finding.get('message', ''), 240)}"
        )
    lines.extend(
        [
            "",
            f"- **Source run:** https://github.com/{client.repo}/actions/runs/{run_id}",
            "",
            "Break-glass procedure: add `.security/break-glass.json` to the PR with these exact finding ids, "
            "a maximum lifetime of 24 hours, and this issue number; then obtain two APPROVED reviews on the "
            "current PR head from the two CODEOWNERS accounts. `security-policy` re-evaluates approvals, the "
            "open CRITICAL issue and expiry. The build/test check is never waived.",
        ]
    )
    body = "\n".join(lines)[:65000]
    with publisher_lock("critical", client.repo, lock_path):
        _fresh_guard(client, pr_number, target_sha)
        ensure_label(client, "security/critical", "b60205", "FleetSec CRITICAL blocking findings and break-glass audit issue")
        existing = list_labeled_issues(client, "security/critical")
        matching = [issue for issue in existing if marker_pr in str(issue.get("body") or "")]
        if len(matching) > 1:
            raise PipelineError("duplicate critical issues detected for PR")
        if matching:
            issue = matching[0]
            issue_number = int(issue["number"])
            was_closed = str(issue.get("state") or "").lower() == "closed"
            if not was_closed and issue.get("title") == title and issue.get("body") == body:
                return {"action": "unchanged", "number": issue_number, "findings": len(finding_ids)}
            _fresh_guard(client, pr_number, target_sha)
            payload = {"title": title, "body": body}
            if was_closed:
                payload["state"] = "open"
            updated = client.request(
                "PATCH",
                f"/repos/{client.repo}/issues/{issue_number}",
                payload,
            )
            if was_closed:
                comment = (
                    f"Reopened automatically: CRITICAL blocking findings remain active for {title_target} "
                    f"in source run https://github.com/{client.repo}/actions/runs/{run_id}."
                )
                _fresh_guard(client, pr_number, target_sha)
                client.request(
                    "POST",
                    f"/repos/{client.repo}/issues/{issue_number}/comments",
                    {"body": sanitize_markdown(comment, 1000)},
                    expected=(201,),
                )
                print(f"critical issue reopened #{issue_number} findings={len(finding_ids)}")
                action = "reopened"
            else:
                print(f"critical issue updated #{issue_number} findings={len(finding_ids)}")
                action = "updated"
            if isinstance(updated, dict):
                issue.update(updated)
            return {"action": action, "number": issue_number, "findings": len(finding_ids)}
        _fresh_guard(client, pr_number, target_sha)
        created = client.request(
            "POST",
            f"/repos/{client.repo}/issues",
            {"title": title, "body": body, "labels": ["security/critical"]},
            expected=(201,),
        )
        print(f"critical issue created #{created['number']} findings={len(finding_ids)}")
        return {"action": "created", "number": int(created["number"]), "findings": len(finding_ids)}


def process_critical_run(
    client: GitHubClient,
    policy: dict,
    run_id: int,
    security_dir: Path | str,
) -> dict:
    run = verify_run(client, policy, run_id)
    if run.get("event") not in ("pull_request", "push"):
        return {"run": run_id, "publish": "unsupported_source_event_skipped"}
    target_sha = str(run.get("head_sha") or "")
    pr_number: int | None = None
    if run.get("event") == "pull_request":
        try:
            pr = resolve_pull_request_for_run(client, policy, run)
        except StaleRunError:
            return {"run": run_id, "publish": "stale_run_skipped"}
        pr_number = pr["number"]
        target_sha = pr["head"]["sha"]
    blockers = collect_blockers(client, policy, run_id, target_sha, security_dir)
    if not blockers:
        return {"run": run_id, "publish": "no_blocking_findings"}
    try:
        result = publish_critical_issue(client, policy, run_id, target_sha, pr_number, blockers)
    except StaleRunError:
        return {"run": run_id, "publish": "stale_run_skipped"}
    return {"run": run_id, "result": result}


def reconcile_critical_runs(
    client: GitHubClient,
    policy: dict,
    security_dir: Path | str,
) -> tuple[list[dict], list[str]]:
    results: list[dict] = []
    errors: list[str] = []
    for run in reconcile_candidate_scan_runs(client, policy):
        run_id = int(run.get("id") or 0)
        try:
            results.append(process_critical_run(client, policy, run_id, security_dir))
        except StaleRunError:
            results.append({"run": run_id, "publish": "stale_run_skipped"})
        except Exception as exc:  # noqa: BLE001
            errors.append(f"critical reconciliation failed for run {run_id}: {type(exc).__name__}: {sanitize_text(str(exc), 160)}")
    return results, errors


def main(argv: list[str] | None = None, client: GitHubClient | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", default=".github/security")
    args = parser.parse_args(argv)
    repo_root = Path(__file__).resolve().parents[2]
    security_dir = Path(args.security_dir)
    if not security_dir.is_absolute():
        security_dir = repo_root / security_dir
    policy = load_policy(security_dir)
    client = client or GitHubClient()
    event_name, event = load_event()
    if event_name not in ("workflow_run", "schedule"):
        print("critical publisher only runs on workflow_run or schedule")
        return 0
    try:
        if event_name == "schedule":
            results, errors = reconcile_critical_runs(client, policy, security_dir)
            print(json.dumps({"event": event_name, "results": results, "errors": errors}, ensure_ascii=False))
            if errors:
                for error in errors:
                    print(error, file=sys.stderr)
                return 1
            return 0
        wf = event.get("workflow_run") or {}
        run_id = int(wf.get("id") or 0)
        result = process_critical_run(client, policy, run_id, security_dir)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except StaleRunError:
        print("critical publisher: stale run skipped before publishing")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"critical publisher failed: {type(exc).__name__}: {sanitize_text(str(exc), 200)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
