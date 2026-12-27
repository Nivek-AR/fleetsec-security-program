#!/usr/bin/env python3
"""Publish or update MEDIUM ZAP findings as idempotent security/medium issues."""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import GitHubClient, PipelineError, iso_now, load_policy, sanitize_markdown, sanitize_text  # noqa: E402
from evaluate_core import recompute_blocking  # noqa: E402
from publish_policy import (  # noqa: E402
    evaluate_source_run,
    extract_report_from_artifact_zip_bytes,
    get_pr,
    list_run_artifacts,
    list_run_jobs,
    load_event,
    verify_run,
)


def ensure_label(client: GitHubClient, name: str, color: str, description: str) -> None:
    encoded = urllib.parse.quote(name, safe="")
    try:
        client.request("GET", f"/repos/{client.repo}/labels/{encoded}")
        return
    except PipelineError:
        pass
    try:
        client.request(
            "POST",
            f"/repos/{client.repo}/labels",
            {"name": name, "color": color, "description": description},
            expected=(201,),
        )
    except PipelineError:
        # A concurrent publisher may have created it; verify it exists.
        client.request("GET", f"/repos/{client.repo}/labels/{encoded}")


def list_labeled_issues(client: GitHubClient, label: str) -> list[dict]:
    issues: list[dict] = []
    for page in range(1, 21):
        batch = client.request(
            "GET",
            f"/repos/{client.repo}/issues?state=all&labels={urllib.parse.quote(label, safe='')}&per_page=100&page={page}",
        )
        if not isinstance(batch, list):
            raise PipelineError("invalid issues list")
        for item in batch:
            if isinstance(item, dict) and not item.get("pull_request"):
                issues.append(item)
        if len(batch) < 100:
            break
    return issues


def get_zap_report(client: GitHubClient, policy: dict, run_id: int, target_sha: str) -> dict:
    artifacts = list_run_artifacts(client, run_id)
    matches = [a for a in artifacts if isinstance(a, dict) and a.get("name") == "zap-report"]
    if len(matches) != 1:
        raise PipelineError("missing or duplicate zap-report artifact")
    if matches[0].get("expired"):
        raise PipelineError("zap-report artifact expired")
    zip_bytes = client.download_artifact_zip(int(matches[0]["id"]))
    report = extract_report_from_artifact_zip_bytes(zip_bytes, "report.json")
    from evaluate_core import validate_trusted_report

    job_policy = next(j for j in policy["required_jobs"] if j["name"] == "dast-zap")
    validate_trusted_report(job_policy, report, target_sha, policy)
    return report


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
        print("medium publisher only runs on workflow_run")
        return 0
    wf = event.get("workflow_run") or {}
    run_id = int(wf.get("id") or 0)
    run = verify_run(client, policy, run_id)
    if run.get("event") not in ("pull_request", "push"):
        print("medium publisher: unsupported source event, skipping")
        return 0

    medium_findings: list[dict] = []
    target_sha = str(run.get("head_sha") or "")
    pr_number: int | None = None
    if run.get("event") == "pull_request":
        prs = wf.get("pull_requests") if isinstance(wf.get("pull_requests"), list) else []
        if not prs:
            raise PipelineError("workflow_run missing pull_requests")
        pr = get_pr(client, int(prs[0]["number"]))
        pr_number = pr["number"]
        target_sha = pr["head"]["sha"]
    report = get_zap_report(client, policy, run_id, target_sha)
    for finding in report.get("findings", []):
        if str(finding.get("severity") or "").upper() == str(policy["dast"].get("issue_severity", "MEDIUM")).upper():
            medium_findings.append(finding)

    if not medium_findings:
        print("medium publisher: no MEDIUM findings")
        return 0

    ensure_label(client, "security/medium", "d9a400", "FleetSec MEDIUM finding tracked automatically")
    existing = list_labeled_issues(client, "security/medium")
    for finding in medium_findings:
        fid = str(finding["id"])
        marker = f"<!-- fleetsec-security:medium:{fid} -->"
        matching = [issue for issue in existing if marker in str(issue.get("body") or "")]
        if len(matching) > 1:
            raise PipelineError("duplicate medium issues detected for stable finding id")
        title = sanitize_text(f"[SECURITY][MEDIUM] {finding['scanner']} {finding['rule']} in {finding['path']}", 120)
        body_parts = [
            marker,
            "## FleetSec MEDIUM finding",
            "",
            f"- **Stable finding id:** `{fid}`",
            f"- **Scanner:** `{sanitize_text(finding['scanner'], 40)}`",
            f"- **Rule:** `{sanitize_text(finding['rule'], 160)}`",
            f"- **Path:** `{sanitize_text(finding['path'], 240)}`",
            f"- **Message:** {sanitize_markdown(finding.get('message', ''), 500)}",
            f"- **Source run:** https://github.com/{client.repo}/actions/runs/{run_id}",
        ]
        if pr_number is not None:
            body_parts.append(f"- **Pull request:** #{pr_number}")
        body_parts.extend(
            [
                "",
                "This issue is created or updated automatically by the trusted `Security Scan` publisher. "
                "It contains no credentials, tokens or Authorization headers.",
            ]
        )
        body = "\n".join(body_parts)[:65000]
        if matching:
            issue = matching[0]
            client.request(
                "PATCH",
                f"/repos/{client.repo}/issues/{int(issue['number'])}",
                {"title": title, "body": body},
            )
            print(f"medium issue updated #{issue['number']} id={fid}")
        else:
            created = client.request(
                "POST",
                f"/repos/{client.repo}/issues",
                {"title": title, "body": body, "labels": ["security/medium"]},
                expected=(201,),
            )
            existing.append(created)
            print(f"medium issue created #{created['number']} id={fid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
