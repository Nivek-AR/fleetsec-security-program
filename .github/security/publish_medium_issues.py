#!/usr/bin/env python3
"""Publish or update MEDIUM ZAP findings as idempotent security/medium issues."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import GitHubClient, PipelineError, load_policy, sanitize_markdown, sanitize_text  # noqa: E402
from publish_policy import (  # noqa: E402
    StaleRunError,
    ensure_pr_head,
    extract_report_from_artifact_zip_bytes,
    list_run_artifacts,
    load_event,
    reconcile_candidate_scan_runs,
    resolve_pull_request_for_run,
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
    """List every labeled non-PR issue by reading pages until the last short page."""
    issues: list[dict] = []
    page = 1
    while True:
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
        page += 1
    return issues


@contextlib.contextmanager
def publisher_lock(kind: str, repo: str, lock_path: str | Path | None = None):
    """Optional local lock for isolated tests; production serializes via GitHub queue: max."""
    if lock_path is None:
        yield
        return
    lock_file = Path(lock_path)
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    handle = open(lock_file, "a+b")
    try:
        if os.name == "nt":
            import msvcrt

            if handle.tell() == 0 and lock_file.stat().st_size == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            while True:
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.05)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        try:
            if os.name == "nt":
                import msvcrt

                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        handle.close()


def _fresh_guard(client: GitHubClient, pr_number: int | None, target_sha: str) -> None:
    if pr_number is not None:
        ensure_pr_head(client, pr_number, target_sha)


def publish_medium_findings(
    client: GitHubClient,
    policy: dict,
    run_id: int,
    target_sha: str,
    pr_number: int | None,
    findings: list[dict],
    *,
    lock_path: str | Path | None = None,
) -> list[dict]:
    results: list[dict] = []
    if not findings:
        return results
    with publisher_lock("medium", client.repo, lock_path):
        _fresh_guard(client, pr_number, target_sha)
        ensure_label(client, "security/medium", "d9a400", "FleetSec MEDIUM finding tracked automatically")
        existing = list_labeled_issues(client, "security/medium")
        for finding in findings:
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
                issue_number = int(issue["number"])
                was_closed = str(issue.get("state") or "").lower() == "closed"
                if not was_closed and issue.get("title") == title and issue.get("body") == body:
                    results.append({"action": "unchanged", "number": issue_number, "id": fid})
                    continue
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
                        f"Reopened automatically: MEDIUM finding `{fid}` is active again in "
                        f"source run https://github.com/{client.repo}/actions/runs/{run_id}."
                    )
                    if pr_number is not None:
                        comment += f" Pull request: #{pr_number}."
                    _fresh_guard(client, pr_number, target_sha)
                    client.request(
                        "POST",
                        f"/repos/{client.repo}/issues/{issue_number}/comments",
                        {"body": sanitize_markdown(comment, 1000)},
                        expected=(201,),
                    )
                    print(f"medium issue reopened #{issue_number} id={fid}")
                    results.append({"action": "reopened", "number": issue_number, "id": fid, "state": updated.get("state") if isinstance(updated, dict) else "open"})
                else:
                    print(f"medium issue updated #{issue_number} id={fid}")
                    results.append({"action": "updated", "number": issue_number, "id": fid})
                if isinstance(updated, dict):
                    issue.update(updated)
            else:
                _fresh_guard(client, pr_number, target_sha)
                created = client.request(
                    "POST",
                    f"/repos/{client.repo}/issues",
                    {"title": title, "body": body, "labels": ["security/medium"]},
                    expected=(201,),
                )
                existing.append(created)
                print(f"medium issue created #{created['number']} id={fid}")
                results.append({"action": "created", "number": int(created["number"]), "id": fid})
    return results


def get_zap_report(
    client: GitHubClient,
    policy: dict,
    run_id: int,
    target_sha: str,
    security_dir: Path | str,
) -> dict:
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
    validate_trusted_report(job_policy, report, target_sha, policy, security_dir=security_dir)
    return report


def process_medium_run(
    client: GitHubClient,
    policy: dict,
    run_id: int,
    security_dir: Path | str,
) -> dict:
    run = verify_run(client, policy, run_id)
    if run.get("event") not in ("pull_request", "push"):
        return {"run": run_id, "publish": "unsupported_source_event_skipped"}
    medium_findings: list[dict] = []
    target_sha = str(run.get("head_sha") or "")
    pr_number: int | None = None
    if run.get("event") == "pull_request":
        try:
            pr = resolve_pull_request_for_run(client, policy, run)
        except StaleRunError:
            return {"run": run_id, "publish": "stale_run_skipped"}
        pr_number = pr["number"]
        target_sha = pr["head"]["sha"]
    report = get_zap_report(client, policy, run_id, target_sha, security_dir)
    for finding in report.get("findings", []):
        if str(finding.get("severity") or "").upper() == str(policy["dast"].get("issue_severity", "MEDIUM")).upper():
            medium_findings.append(finding)
    if not medium_findings:
        return {"run": run_id, "publish": "no_medium_findings"}
    try:
        results = publish_medium_findings(client, policy, run_id, target_sha, pr_number, medium_findings)
    except StaleRunError:
        return {"run": run_id, "publish": "stale_run_skipped"}
    return {"run": run_id, "results": results}


def reconcile_medium_runs(
    client: GitHubClient,
    policy: dict,
    security_dir: Path | str,
) -> tuple[list[dict], list[str]]:
    results: list[dict] = []
    errors: list[str] = []
    for run in reconcile_candidate_scan_runs(client, policy):
        run_id = int(run.get("id") or 0)
        try:
            results.append(process_medium_run(client, policy, run_id, security_dir))
        except StaleRunError:
            results.append({"run": run_id, "publish": "stale_run_skipped"})
        except Exception as exc:  # noqa: BLE001
            errors.append(f"medium reconciliation failed for run {run_id}: {type(exc).__name__}: {sanitize_text(str(exc), 160)}")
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
        print("medium publisher only runs on workflow_run or schedule")
        return 0
    try:
        if event_name == "schedule":
            results, errors = reconcile_medium_runs(client, policy, security_dir)
            print(json.dumps({"event": event_name, "results": results, "errors": errors}, ensure_ascii=False))
            if errors:
                for error in errors:
                    print(error, file=sys.stderr)
                return 1
            return 0
        wf = event.get("workflow_run") or {}
        run_id = int(wf.get("id") or 0)
        result = process_medium_run(client, policy, run_id, security_dir)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except StaleRunError:
        print("medium publisher: stale run skipped before publishing")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"medium publisher failed: {type(exc).__name__}: {sanitize_text(str(exc), 200)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
