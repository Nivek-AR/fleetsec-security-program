#!/usr/bin/env python3
"""Break-glass expiry watchdog: waits in bounded chunks and requests failure publication."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

SECURITY_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SECURITY_DIR))

from common import (  # noqa: E402
    GitHubClient,
    PipelineError,
    atomic_write_json,
    iso_now,
    load_policy,
    parse_iso,
    utcnow,
)
from publish_policy import (  # noqa: E402
    StaleRunError,
    break_glass_watchdog_key,
    evaluate_pr_decision,
    fetch_exception,
    find_latest_scan_run,
    get_pr,
    list_watchdog_runs,
    publish_status,
    watchdog_run_title,
)

ACTIVE_RUN_STATUSES = {"queued", "in_progress", "waiting", "pending", "requested", "action_required"}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
KEY_RE = re.compile(r"^[0-9a-f]{32}$")
DIGITS_RE = re.compile(r"^[0-9]+$")


def _watchdog_config(policy: dict) -> dict:
    return policy["break_glass"]["watchdog"]


def collect_input_errors(env: dict, max_chunks: int) -> list[str]:
    errors: list[str] = []
    pr_raw = str(env.get("WATCHDOG_PR_NUMBER") or "")
    if not DIGITS_RE.match(pr_raw) or int(pr_raw) <= 0:
        errors.append("WATCHDOG_PR_NUMBER must be a positive integer")
    sha = str(env.get("WATCHDOG_HEAD_SHA") or "")
    if not SHA_RE.match(sha):
        errors.append("WATCHDOG_HEAD_SHA must be a 40-character lowercase hex SHA")
    expires = str(env.get("WATCHDOG_EXPIRES_AT") or "")
    try:
        parse_iso(expires)
    except PipelineError:
        errors.append("WATCHDOG_EXPIRES_AT must be an ISO-8601 UTC timestamp ending in Z")
    key = str(env.get("WATCHDOG_KEY") or "")
    if not KEY_RE.match(key):
        errors.append("WATCHDOG_KEY must be a 32-character lowercase hex string")
    chunk_raw = str(env.get("WATCHDOG_CHUNK") or "")
    if not DIGITS_RE.match(chunk_raw) or int(chunk_raw) < 1 or int(chunk_raw) > max_chunks:
        errors.append(f"WATCHDOG_CHUNK must be an integer between 1 and {max_chunks}")
    return errors


def validate_inputs(env: dict, max_chunks: int) -> dict:
    errors = collect_input_errors(env, max_chunks)
    if errors:
        raise PipelineError("; ".join(errors))
    return {
        "pr_number": int(str(env["WATCHDOG_PR_NUMBER"])),
        "head_sha": str(env["WATCHDOG_HEAD_SHA"]),
        "expires_at": str(env["WATCHDOG_EXPIRES_AT"]),
        "watchdog_key": str(env["WATCHDOG_KEY"]),
        "chunk": int(str(env["WATCHDOG_CHUNK"])),
    }


def _base_result(inputs: dict, action: str, reason: str, sleep_seconds: int = 0, next_chunk: int | None = None) -> dict:
    result = {
        "pr_number": inputs["pr_number"],
        "head_sha": inputs["head_sha"],
        "expires_at": inputs["expires_at"],
        "watchdog_key": inputs["watchdog_key"],
        "chunk": inputs["chunk"],
        "action": action,
        "reason": reason,
        "sleep_seconds": int(sleep_seconds),
    }
    if next_chunk is not None:
        result["next_chunk"] = int(next_chunk)
    return result


def _active_duplicate(client: GitHubClient, policy: dict, inputs: dict, current_run_id: int | None) -> bool:
    title = watchdog_run_title(inputs["watchdog_key"], inputs["chunk"])
    try:
        runs = list_watchdog_runs(client, policy)
    except Exception:  # noqa: BLE001
        return False
    for run in runs:
        if not isinstance(run, dict):
            continue
        if str(run.get("display_title") or "") != title:
            continue
        status = str(run.get("status") or "")
        conclusion = str(run.get("conclusion") or "")
        already_handled = status in ACTIVE_RUN_STATUSES or (status == "completed" and conclusion == "success")
        if not already_handled:
            continue
        if current_run_id is not None:
            try:
                run_id = int(run.get("id") or 0)
            except (TypeError, ValueError):
                continue
            if run_id >= int(current_run_id):
                continue
        return True
    return False


def _reload_state(client: GitHubClient, policy: dict, inputs: dict) -> tuple[dict | None, str | None]:
    pr = get_pr(client, inputs["pr_number"])
    if pr.get("state") != "open":
        return None, "pr_not_open"
    head = pr.get("head") or {}
    if str(head.get("sha") or "") != inputs["head_sha"]:
        return None, "head_moved"
    if str((head.get("repo") or {}).get("full_name") or "") != client.repo:
        return None, "not_same_repo"
    has_exception, exception, exception_errors = fetch_exception(client, policy, pr)
    if not has_exception or exception_errors or not isinstance(exception, dict):
        return None, "exception_changed"
    if str(exception.get("expires_at") or "") != inputs["expires_at"]:
        return None, "exception_changed"
    try:
        parse_iso(inputs["expires_at"])
    except PipelineError:
        return None, "exception_changed"
    expected_key = break_glass_watchdog_key(
        inputs["pr_number"], inputs["head_sha"], inputs["expires_at"], exception
    )
    if expected_key != inputs["watchdog_key"]:
        return None, "exception_changed"
    return pr, None


def _evaluate(
    client: GitHubClient,
    policy: dict,
    pr: dict,
    now_fn,
) -> tuple[str | None, str | None, dict | None, str | None]:
    run = find_latest_scan_run(client, policy, pr)
    if run is None:
        return None, None, None, "missing_scan_run"
    try:
        state, description, _target_url, meta = evaluate_pr_decision(
            client, policy, pr, int(run["id"]), iso_now(), now=now_fn()
        )
    except StaleRunError:
        return None, None, None, "stale_head"
    return state, description, meta, None


def run_watch(
    client: GitHubClient,
    policy: dict,
    inputs: dict,
    *,
    now_fn,
    sleep_fn,
    current_run_id: int | None = None,
) -> dict:
    if _active_duplicate(client, policy, inputs, current_run_id):
        return _base_result(inputs, "duplicate", "duplicate")

    pr, stop = _reload_state(client, policy, inputs)
    if stop is not None or pr is None:
        return _base_result(inputs, "stop", stop or "pr_not_open")

    state, description, meta, stop = _evaluate(client, policy, pr, now_fn)
    if stop is not None:
        if stop == "missing_scan_run":
            return _base_result(inputs, "publish_failure", "missing_scan_run")
        return _base_result(inputs, "stop", stop)
    if state == "failure":
        return _base_result(inputs, "publish_failure", description or "policy_failure")
    if state != "success" or not isinstance(meta, dict):
        return _base_result(inputs, "stop", "unexpected_decision")

    expires = parse_iso(inputs["expires_at"])
    remaining = (expires - now_fn()).total_seconds()
    max_sleep_seconds = int(_watchdog_config(policy)["max_chunk_minutes"]) * 60
    sleep_seconds = int(min(max(0.0, remaining), float(max_sleep_seconds)))
    if sleep_seconds > 0:
        sleep_fn(sleep_seconds)

    pr, stop = _reload_state(client, policy, inputs)
    if stop is not None or pr is None:
        return _base_result(inputs, "stop", stop or "pr_not_open", sleep_seconds)

    state, description, meta, stop = _evaluate(client, policy, pr, now_fn)
    if stop is not None:
        if stop == "missing_scan_run":
            return _base_result(inputs, "publish_failure", "missing_scan_run", sleep_seconds)
        return _base_result(inputs, "stop", stop, sleep_seconds)
    if state == "failure":
        return _base_result(inputs, "publish_failure", description or "policy_failure", sleep_seconds)
    if state != "success" or not isinstance(meta, dict):
        return _base_result(inputs, "stop", "unexpected_decision", sleep_seconds)

    max_chunks = int(_watchdog_config(policy)["max_chunks"])
    if int(inputs["chunk"]) < max_chunks:
        return _base_result(inputs, "chain", "still_valid", sleep_seconds, next_chunk=int(inputs["chunk"]) + 1)
    return _base_result(inputs, "stop", "chain_limit", sleep_seconds)


def run_publish(client: GitHubClient, policy: dict, inputs: dict, *, now_fn=None) -> dict:
    now_fn = now_fn or utcnow
    pr, stop = _reload_state(client, policy, inputs)
    if stop is not None or pr is None:
        return {"action": "skipped", "reason": stop or "pr_not_open"}
    run = find_latest_scan_run(client, policy, pr)
    if run is None:
        state = "failure"
        description = "blocked: missing Security Scan run for head"
        target_url = f"https://github.com/{client.repo}/pull/{inputs['pr_number']}"
    else:
        try:
            state, description, target_url, _meta = evaluate_pr_decision(
                client, policy, pr, int(run["id"]), iso_now(), now=now_fn()
            )
        except StaleRunError:
            return {"action": "skipped", "reason": "stale"}
    if state != "failure":
        return {"action": "skipped", "reason": "not_failure"}
    outcome = publish_status(
        client,
        policy,
        inputs["head_sha"],
        "failure",
        description,
        target_url,
        pr_number=inputs["pr_number"],
        evaluation_started_at=iso_now(),
        only_if_changed=True,
    )
    return {
        "action": "published" if outcome == "published" else "skipped",
        "outcome": outcome,
        "state": state,
        "description": description,
    }


def _write_github_output(env: dict, result: dict) -> None:
    path = env.get("GITHUB_OUTPUT")
    if not path:
        return
    keys = ("action", "reason", "pr_number", "head_sha", "expires_at", "watchdog_key", "chunk", "next_chunk")
    with open(path, "a", encoding="utf-8") as handle:
        for key in keys:
            value = result.get(key)
            if value is None:
                continue
            text = str(value).replace("\r", " ").replace("\n", " ").strip()
            handle.write(f"{key}={text}\n")


def main(
    argv: list[str] | None = None,
    client: GitHubClient | None = None,
    now_fn=None,
    sleep_fn=None,
    env: dict | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("watch", "publish"), default="watch")
    parser.add_argument("--security-dir", default=".github/security")
    parser.add_argument("--output-path", default=None)
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[2]
    security_dir = Path(args.security_dir)
    if not security_dir.is_absolute():
        security_dir = repo_root / security_dir
    policy = load_policy(security_dir)
    max_chunks = int(_watchdog_config(policy)["max_chunks"])
    active_env = os.environ if env is None else env

    try:
        inputs = validate_inputs(active_env, max_chunks)
    except PipelineError as exc:
        errors = [part for part in str(exc).split("; ") if part]
        print(json.dumps({"action": "invalid_input", "errors": errors}))
        return 2

    now_fn = now_fn or utcnow
    sleep_fn = sleep_fn or time.sleep
    client = client or GitHubClient()
    current_run_id: int | None = None
    run_id_raw = str(active_env.get("WATCHDOG_RUN_ID") or "")
    if DIGITS_RE.match(run_id_raw):
        current_run_id = int(run_id_raw)

    if args.mode == "watch":
        result = run_watch(
            client,
            policy,
            inputs,
            now_fn=now_fn,
            sleep_fn=sleep_fn,
            current_run_id=current_run_id,
        )
    else:
        result = run_publish(client, policy, inputs, now_fn=now_fn)

    if args.output_path:
        atomic_write_json(Path(args.output_path), result)
    _write_github_output(active_env, result)
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
