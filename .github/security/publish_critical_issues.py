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
from publish_medium_issues import ensure_label, list_labeled_issues  # noqa: E402
from publish_policy import get_pr, load_event, verify_run  # noqa: E402


def collect_blockers(client: GitHubClient, policy: dict, run_id: int, target_sha: str) -> list[dict]:
    from evaluate_core import validate_trusted_report
    from publish_policy import extract_file_from_artifact_zip_bytes, extract_report_from_artifact_zip_bytes, list_run_artifacts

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
            validate_trusted_report(job_policy, report, target_sha, policy)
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", default=".github/security")
    args = parser.parse_args()
    repo_root = Path(__file__).resolve().parents[2]
    security_dir = Path(args.security_dir)
    if not security_dir.is_absolute():
        security_dir = repo_root / security_dir
    policy = load_policy(security_dir)
    client = GitHubClient()
    event_name, event = load_event()
    if event_name != "workflow_run":
        print("critical publisher only runs on workflow_run")
        return 0
    wf = event.get("workflow_run") or {}
    run_id = int(wf.get("id") or 0)
    run = verify_run(client, policy, run_id)
    if run.get("event") not in ("pull_request", "push"):
        print("critical publisher: unsupported source event, skipping")
        return 0

    target_sha = str(run.get("head_sha") or "")
    pr_number: int | None = None
    if run.get("event") == "pull_request":
        prs = wf.get("pull_requests") if isinstance(wf.get("pull_requests"), list) else []
        if not prs:
            raise PipelineError("workflow_run missing pull_requests")
        pr = get_pr(client, int(prs[0]["number"]))
        pr_number = pr["number"]
        target_sha = pr["head"]["sha"]

    blockers = collect_blockers(client, policy, run_id, target_sha)
    if not blockers:
        print("critical publisher: no blocking findings")
        return 0
    finding_ids = sorted({str(f["id"]) for f in blockers})
    marker_pr = f"<!-- fleetsec-security:critical:pr-{pr_number} -->" if pr_number is not None else f"<!-- fleetsec-security:critical:commit-{target_sha[:12]} -->"
    marker_findings = f"<!-- fleetsec-security:findings:{json_compact(finding_ids)} -->"
    ensure_label(client, "security/critical", "b60205", "FleetSec CRITICAL blocking findings and break-glass audit issue")
    existing = list_labeled_issues(client, "security/critical")
    matching = [issue for issue in existing if marker_pr in str(issue.get("body") or "")]
    if len(matching) > 1:
        raise PipelineError("duplicate critical issues detected for PR")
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
    if matching:
        issue = matching[0]
        client.request(
            "PATCH",
            f"/repos/{client.repo}/issues/{int(issue['number'])}",
            {"title": title, "body": body},
        )
        print(f"critical issue updated #{issue['number']} findings={len(finding_ids)}")
    else:
        created = client.request(
            "POST",
            f"/repos/{client.repo}/issues",
            {"title": title, "body": body, "labels": ["security/critical"]},
            expected=(201,),
        )
        print(f"critical issue created #{created['number']} findings={len(finding_ids)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
