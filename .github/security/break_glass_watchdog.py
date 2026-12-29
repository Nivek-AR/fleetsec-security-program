#!/usr/bin/env python3
"""Break-glass expiry watchdog, chain dispatcher, closeout and independent supervisor."""

from __future__ import annotations

import argparse
import json
import math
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
    sanitize_text,
    utcnow,
)
from publish_policy import (  # noqa: E402
    StaleRunError,
    break_glass_watchdog_key,
    dispatch_and_confirm_watchdog,
    evaluate_pr_decision,
    fetch_exception,
    find_active_watchdog_run,
    find_latest_scan_run,
    get_pr,
    list_validated_watchdog_runs,
    load_event,
    publish_status,
    resolve_watchdog_workflow_id,
    watchdog_run_handled,
    watchdog_run_identity,
    watchdog_run_visible,
)

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
KEY_RE = re.compile(r"^[0-9a-f]{32}$")
DIGITS_RE = re.compile(r"^[0-9]+$")
ABNORMAL_SUPERVISOR_CONCLUSIONS = {"failure", "cancelled", "timed_out", "startup_failure"}
SAFE_STOP_REASONS = {"pr_not_open", "head_moved", "not_same_repo"}
RETRYABLE_FAILURE_MARKERS = (
    "unverifiable",
    "policy evaluation failed",
    "invalid break-glass file",
    "CODEOWNERS unreadable",
)


def _watchdog_config(policy: dict) -> dict:
    return policy["break_glass"]["watchdog"]


def _int_attempts(policy: dict, key: str, default: int) -> int:
    return max(1, int(_watchdog_config(policy).get(key, default)))


def _delay_seconds(policy: dict, key: str, default: float) -> float:
    try:
        return max(0.0, float(_watchdog_config(policy).get(key, default)))
    except (TypeError, ValueError):
        return float(default)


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


def _active_duplicate(
    client: GitHubClient,
    policy: dict,
    inputs: dict,
    current_run_id: int | None,
    *,
    sleep_fn,
) -> str:
    """Return duplicate | none | error. API errors are never treated as 'no duplicate'."""
    attempts = _int_attempts(policy, "verify_attempts", 3)
    delay = _delay_seconds(policy, "verify_delay_seconds", 2)
    last_error = False
    for attempt in range(attempts):
        entries, error = list_validated_watchdog_runs(client, policy)
        if error is not None:
            last_error = True
            if attempt < attempts - 1:
                sleep_fn(delay)
            continue
        last_error = False
        for entry in entries:
            run = entry["run"]
            parsed = entry["identity"]
            if (
                parsed["pr_number"] != inputs["pr_number"]
                or parsed["head_sha"] != inputs["head_sha"]
                or parsed["watchdog_key"] != inputs["watchdog_key"]
                or parsed["chunk"] != inputs["chunk"]
            ):
                continue
            if not watchdog_run_handled(run):
                continue
            if current_run_id is not None:
                if int(run["id"]) >= int(current_run_id):
                    continue
            return "duplicate"
        return "none"
    return "error" if last_error else "none"


def _reload_basic(client: GitHubClient, policy: dict, inputs: dict, sleep_fn) -> tuple[dict | None, dict | None, str]:
    """Return (pr, exception, status). status ok | pr_not_open | head_moved | not_same_repo | verification_failed."""
    attempts = _int_attempts(policy, "verify_attempts", 3)
    delay = _delay_seconds(policy, "verify_delay_seconds", 2)
    for attempt in range(attempts):
        last_attempt = attempt >= attempts - 1
        try:
            pr = get_pr(client, inputs["pr_number"])
        except Exception:  # noqa: BLE001
            if last_attempt:
                return None, None, "verification_failed"
            sleep_fn(delay)
            continue
        if pr.get("state") != "open":
            return None, None, "pr_not_open"
        head = pr.get("head") or {}
        if str(head.get("sha") or "") != inputs["head_sha"]:
            return None, None, "head_moved"
        if str((head.get("repo") or {}).get("full_name") or "") != client.repo:
            return None, None, "not_same_repo"
        try:
            has_exception, exception, exception_errors = fetch_exception(client, policy, pr)
        except Exception:  # noqa: BLE001
            if last_attempt:
                return None, None, "verification_failed"
            sleep_fn(delay)
            continue
        if exception_errors:
            transient = any("unreadable" in str(err).lower() for err in exception_errors)
            if transient and not last_attempt:
                sleep_fn(delay)
                continue
            return None, None, "verification_failed"
        if not has_exception or not isinstance(exception, dict):
            if last_attempt:
                return None, None, "verification_failed"
            sleep_fn(delay)
            continue
        expires = str(exception.get("expires_at") or "")
        try:
            parse_iso(expires)
        except PipelineError:
            if last_attempt:
                return None, None, "verification_failed"
            sleep_fn(delay)
            continue
        if expires != inputs["expires_at"]:
            if last_attempt:
                return None, None, "verification_failed"
            sleep_fn(delay)
            continue
        expected_key = break_glass_watchdog_key(
            inputs["pr_number"], inputs["head_sha"], expires, exception
        )
        if expected_key != inputs["watchdog_key"]:
            if last_attempt:
                return None, None, "verification_failed"
            sleep_fn(delay)
            continue
        return pr, exception, "ok"
    return None, None, "verification_failed"


def _failure_is_retryable(description: str) -> bool:
    lowered = str(description or "").lower()
    return any(marker.lower() in lowered for marker in RETRYABLE_FAILURE_MARKERS)


def _evaluate_with_retries(
    client: GitHubClient,
    policy: dict,
    pr: dict,
    now_fn,
    sleep_fn,
    security_dir: Path | str,
) -> dict:
    attempts = _int_attempts(policy, "verify_attempts", 3)
    delay = _delay_seconds(policy, "verify_delay_seconds", 2)
    last: dict | None = None
    for attempt in range(attempts):
        last_attempt = attempt >= attempts - 1
        try:
            run = find_latest_scan_run(client, policy, pr)
        except Exception:  # noqa: BLE001
            run = None
        if run is None:
            return {
                "state": "failure",
                "description": "blocked: missing Security Scan run for head",
                "target_url": f"https://github.com/{client.repo}/pull/{pr['number']}",
                "meta": None,
            }
        try:
            state, description, target_url, meta = evaluate_pr_decision(
                client,
                policy,
                pr,
                int(run["id"]),
                iso_now(),
                now=now_fn(),
                security_dir=security_dir,
            )
        except StaleRunError:
            if last_attempt:
                return {
                    "state": "failure",
                    "description": "blocked: policy evaluation failed (StaleRunError)",
                    "target_url": f"https://github.com/{client.repo}/pull/{pr['number']}",
                    "meta": None,
                }
            sleep_fn(delay)
            continue
        except Exception as exc:  # noqa: BLE001
            if last_attempt:
                return {
                    "state": "failure",
                    "description": f"blocked: policy evaluation failed ({type(exc).__name__})",
                    "target_url": f"https://github.com/{client.repo}/actions/runs/{run['id']}",
                    "meta": None,
                }
            sleep_fn(delay)
            continue
        last = {"state": state, "description": description, "target_url": target_url, "meta": meta}
        if state == "failure" and _failure_is_retryable(description) and not last_attempt:
            sleep_fn(delay)
            continue
        return last
    return last or {
        "state": "failure",
        "description": "blocked: policy evaluation failed (PipelineError)",
        "target_url": f"https://github.com/{client.repo}/pull/{pr['number']}",
        "meta": None,
    }


def _sleep_until_expiry_margin(expires, margin_seconds, attempts, now_fn, sleep_fn):
    slept = 0
    for _ in range(max(1, attempts)):
        needed = (expires - now_fn()).total_seconds() + float(margin_seconds)
        if needed <= 0:
            return slept
        step = int(math.ceil(needed))
        if step > 0:
            sleep_fn(step)
            slept += step
    needed = (expires - now_fn()).total_seconds() + float(margin_seconds)
    return slept if needed <= 0 else None


def run_watch(
    client: GitHubClient,
    policy: dict,
    inputs: dict,
    *,
    now_fn,
    sleep_fn,
    current_run_id: int | None = None,
    security_dir: Path | str = SECURITY_DIR,
) -> dict:
    duplicate = _active_duplicate(client, policy, inputs, current_run_id, sleep_fn=sleep_fn)
    if duplicate == "duplicate":
        return _base_result(inputs, "duplicate", "duplicate")
    if duplicate == "error":
        return _base_result(inputs, "publish_failure", "duplicate_check_failed")

    pr, _exception, status = _reload_basic(client, policy, inputs, sleep_fn)
    if status in SAFE_STOP_REASONS:
        return _base_result(inputs, "stop", status)
    if status == "verification_failed" or pr is None:
        return _base_result(inputs, "publish_failure", "verification_failed")

    evaluation = _evaluate_with_retries(client, policy, pr, now_fn, sleep_fn, security_dir)
    if evaluation["state"] == "failure":
        return _base_result(inputs, "publish_failure", evaluation["description"] or "policy_failure")
    if evaluation["state"] != "success" or not isinstance(evaluation.get("meta"), dict):
        return _base_result(inputs, "publish_failure", "verification_failed")

    cfg = _watchdog_config(policy)
    expires = parse_iso(inputs["expires_at"])
    max_sleep_seconds = int(cfg["max_chunk_minutes"]) * 60
    expiry_margin = max(0, int(cfg.get("expiry_verify_margin_seconds", 30)))
    verify_attempts = _int_attempts(policy, "verify_attempts", 3)
    remaining = (expires - now_fn()).total_seconds()
    covers_expiry = remaining <= float(max_sleep_seconds)
    slept_total = 0
    if covers_expiry:
        slept = _sleep_until_expiry_margin(
            expires, expiry_margin, verify_attempts, now_fn, sleep_fn
        )
        if slept is None:
            return _base_result(inputs, "publish_failure", "verification_failed")
        slept_total = slept
    else:
        if max_sleep_seconds > 0:
            sleep_fn(max_sleep_seconds)
            slept_total = max_sleep_seconds
        tail_remaining = (expires - now_fn()).total_seconds()
        if tail_remaining <= float(expiry_margin):
            covers_expiry = True
            if tail_remaining > 0:
                extra = _sleep_until_expiry_margin(
                    expires, expiry_margin, verify_attempts, now_fn, sleep_fn
                )
                if extra is None:
                    return _base_result(inputs, "publish_failure", "verification_failed", slept_total)
                slept_total += extra

    pr, _exception, status = _reload_basic(client, policy, inputs, sleep_fn)
    if status in SAFE_STOP_REASONS:
        return _base_result(inputs, "stop", status, slept_total)
    if status == "verification_failed" or pr is None:
        return _base_result(inputs, "publish_failure", "verification_failed", slept_total)

    evaluation = _evaluate_with_retries(client, policy, pr, now_fn, sleep_fn, security_dir)
    if evaluation["state"] == "failure":
        return _base_result(inputs, "publish_failure", evaluation["description"] or "policy_failure", slept_total)
    if evaluation["state"] != "success" or not isinstance(evaluation.get("meta"), dict):
        return _base_result(inputs, "publish_failure", "verification_failed", slept_total)
    if covers_expiry:
        return _base_result(inputs, "publish_failure", "expiry_unverified", slept_total)

    max_chunks = int(cfg["max_chunks"])
    if int(inputs["chunk"]) < max_chunks:
        return _base_result(inputs, "chain", "still_valid", slept_total, next_chunk=int(inputs["chunk"]) + 1)
    return _base_result(inputs, "publish_failure", "chain_limit", slept_total)


def _publish_failure_description(reason: str | None) -> str:
    if reason == "chain_limit":
        return "blocked: break-glass watchdog failed (chain_limit)"
    if reason in ("verification_failed", "duplicate_check_failed"):
        return "blocked: break-glass watchdog verification failed"
    if isinstance(reason, str) and reason.startswith("blocked:"):
        return sanitize_text(reason, 135)
    if isinstance(reason, str) and reason:
        return f"blocked: break-glass watchdog failure ({sanitize_text(reason, 60)})"
    return "blocked: break-glass watchdog failure"


def run_publish(
    client: GitHubClient,
    policy: dict,
    inputs: dict,
    *,
    now_fn=None,
    sleep_fn=None,
    reason=None,
    security_dir: Path | str = SECURITY_DIR,
) -> dict:
    now_fn = now_fn or utcnow
    sleep_fn = sleep_fn or time.sleep
    pr, _exception, status = _reload_basic(client, policy, inputs, sleep_fn)
    if status in SAFE_STOP_REASONS:
        return {"action": "skipped", "reason": status}
    if status == "verification_failed" or pr is None:
        if reason is None:
            return {"action": "skipped", "reason": "verification_failed"}
        description = "blocked: break-glass watchdog verification failed"
        target_url = f"https://github.com/{client.repo}/pull/{inputs['pr_number']}"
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
            "state": "failure",
            "description": description,
        }
    evaluation = _evaluate_with_retries(client, policy, pr, now_fn, sleep_fn, security_dir)
    if evaluation["state"] == "failure":
        state = "failure"
        description = evaluation["description"]
        target_url = evaluation["target_url"]
    else:
        if reason is None:
            return {"action": "skipped", "reason": "not_failure"}
        state = "failure"
        description = _publish_failure_description(reason)
        target_url = evaluation.get("target_url") or f"https://github.com/{client.repo}/pull/{inputs['pr_number']}"
    outcome = publish_status(
        client,
        policy,
        inputs["head_sha"],
        state,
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


def _safe_finalize_state(
    watch_result: str,
    publish_result: str,
    chain_result: str,
    watch_action: str,
    watch_reason: str,
) -> bool:
    if watch_result == "success":
        if watch_action == "duplicate":
            return True
        if watch_action == "stop" and watch_reason in SAFE_STOP_REASONS:
            return True
        if watch_action == "chain" and chain_result == "success":
            return True
    return False


def run_finalize(
    client: GitHubClient,
    policy: dict,
    inputs: dict,
    *,
    watch_result: str,
    publish_result: str,
    chain_result: str,
    watch_action: str,
    watch_reason: str,
    now_fn=None,
    sleep_fn=None,
    security_dir: Path | str = SECURITY_DIR,
) -> dict:
    if _safe_finalize_state(watch_result, publish_result, chain_result, watch_action, watch_reason):
        return {"action": "skipped", "reason": "safe_state"}
    if watch_result == "success" and watch_action == "chain" and chain_result != "success":
        reason = "chain_dispatch_failed"
    elif watch_result == "success" and watch_action == "publish_failure":
        reason = watch_reason or "publish_failure"
    elif watch_result == "success":
        reason = watch_reason or watch_action or "watchdog_interrupted"
    else:
        reason = f"watchdog_{watch_result or 'missing'}"
    return run_publish(
        client,
        policy,
        inputs,
        now_fn=now_fn,
        sleep_fn=sleep_fn,
        reason=reason,
        security_dir=security_dir,
    )


def _supervisor_fetch_exception(client: GitHubClient, policy: dict, pr: dict, sleep_fn) -> tuple[bool, object, list[str]]:
    attempts = _int_attempts(policy, "verify_attempts", 3)
    delay = _delay_seconds(policy, "verify_delay_seconds", 2)
    has_exception, exception, errors = False, None, ["read_failed"]
    for attempt in range(attempts):
        has_exception, exception, errors = fetch_exception(client, policy, pr)
        transient = bool(errors) and any("unreadable" in str(err).lower() for err in errors)
        if not transient:
            return has_exception, exception, errors
        if attempt < attempts - 1:
            sleep_fn(delay)
    return has_exception, exception, errors


def run_supervise(
    client: GitHubClient,
    policy: dict,
    *,
    event_name: str,
    event: dict,
    now_fn=None,
    sleep_fn=None,
    security_dir: Path | str = SECURITY_DIR,
) -> dict:
    now_fn = now_fn or utcnow
    sleep_fn = sleep_fn or time.sleep
    if event_name != "workflow_run":
        return {"action": "skipped", "reason": "unsupported_event"}
    workflow_event = event.get("workflow_run") if isinstance(event, dict) else None
    if not isinstance(workflow_event, dict):
        return {"action": "skipped", "reason": "invalid_event"}
    try:
        run_id = int(workflow_event.get("id") or 0)
    except (TypeError, ValueError):
        run_id = 0
    if run_id <= 0 or not watchdog_run_visible(workflow_event):
        return {"action": "skipped", "reason": "invalid_event"}
    event_repo = str(
        (workflow_event.get("repository") or {}).get("full_name")
        or (event.get("repository") or {}).get("full_name")
        or ""
    )
    if event_repo and event_repo != client.repo:
        return {"action": "skipped", "reason": "invalid_event"}
    workflow_id, workflow_error = resolve_watchdog_workflow_id(client, policy)
    if workflow_error is not None:
        return {"action": "error", "reason": workflow_error}
    event_identity = watchdog_run_identity(
        policy, workflow_event, workflow_id=workflow_id, repo=None
    )
    event_head_sha = str(workflow_event.get("head_sha") or "")
    if event_identity is None or not event_head_sha:
        return {"action": "skipped", "reason": "invalid_event"}
    attempts = _int_attempts(policy, "verify_attempts", 3)
    delay = _delay_seconds(policy, "verify_delay_seconds", 2)
    run: object = None
    for attempt in range(attempts):
        try:
            run = client.request("GET", f"/repos/{client.repo}/actions/runs/{run_id}")
            break
        except Exception:  # noqa: BLE001
            if attempt >= attempts - 1:
                return {"action": "error", "reason": "run_unreadable"}
            sleep_fn(delay)
    if not isinstance(run, dict):
        return {"action": "error", "reason": "run_unreadable"}
    if not watchdog_run_visible(run):
        return {"action": "skipped", "reason": "unverified_run"}
    correlation = watchdog_run_identity(policy, run, workflow_id=workflow_id, repo=client.repo)
    if correlation is None or correlation != event_identity:
        return {"action": "skipped", "reason": "unverified_run"}
    if (
        int(run.get("workflow_id") or 0) != int(workflow_event.get("workflow_id") or 0)
        or str(run.get("path") or "") != str(workflow_event.get("path") or "")
        or str(run.get("event") or "") != str(workflow_event.get("event") or "")
        or str(run.get("head_branch") or "") != str(workflow_event.get("head_branch") or "")
        or str(run.get("head_sha") or "") != event_head_sha
        or str(run.get("display_title") or "") != str(workflow_event.get("display_title") or "")
        or str(run.get("status") or "") != str(workflow_event.get("status") or "")
        or (run.get("conclusion") or None) != (workflow_event.get("conclusion") or None)
    ):
        return {"action": "skipped", "reason": "unverified_run"}
    if str(run.get("status") or "") != "completed":
        return {"action": "skipped", "reason": "run_not_completed"}
    conclusion = str(run.get("conclusion") or "")
    if conclusion not in ABNORMAL_SUPERVISOR_CONCLUSIONS:
        return {"action": "skipped", "reason": f"conclusion_{conclusion or 'none'}"}

    pr: dict | None = None
    for attempt in range(attempts):
        try:
            pr = get_pr(client, correlation["pr_number"])
            break
        except Exception:  # noqa: BLE001
            if attempt >= attempts - 1:
                return {"action": "error", "reason": "pr_unreadable"}
            sleep_fn(delay)
    if not isinstance(pr, dict):
        return {"action": "error", "reason": "pr_unreadable"}
    if pr.get("state") != "open":
        return {"action": "skipped", "reason": "pr_not_open"}
    head = pr.get("head") or {}
    if str(head.get("sha") or "") != correlation["head_sha"]:
        return {"action": "skipped", "reason": "head_moved"}
    if str(((pr.get("base") or {}).get("repo") or {}).get("full_name") or "") != client.repo:
        return {"action": "skipped", "reason": "correlation_mismatch"}
    if str((pr.get("base") or {}).get("ref") or "") != str(policy.get("default_branch") or "main"):
        return {"action": "skipped", "reason": "correlation_mismatch"}
    if str((head.get("repo") or {}).get("full_name") or "") != client.repo:
        return {"action": "skipped", "reason": "not_same_repo"}
    has_exception, exception, exception_errors = _supervisor_fetch_exception(client, policy, pr, sleep_fn)
    if exception_errors:
        transient = any("unreadable" in str(err).lower() for err in exception_errors)
        if transient:
            description = "blocked: break-glass watchdog verification failed"
            outcome = publish_status(
                client,
                policy,
                correlation["head_sha"],
                "failure",
                description,
                f"https://github.com/{client.repo}/pull/{correlation['pr_number']}",
                pr_number=correlation["pr_number"],
                evaluation_started_at=iso_now(),
                only_if_changed=True,
            )
            return {
                "action": "published" if outcome == "published" else "skipped",
                "outcome": outcome,
                "state": "failure",
                "description": description,
                "reason": "correlation_unverifiable",
                "run_id": run_id,
            }
        return {"action": "skipped", "reason": "correlation_mismatch"}
    if not has_exception or not isinstance(exception, dict):
        return {"action": "skipped", "reason": "correlation_mismatch"}
    expires = str(exception.get("expires_at") or "")
    try:
        parse_iso(expires)
    except PipelineError:
        return {"action": "skipped", "reason": "correlation_mismatch"}
    expected_key = break_glass_watchdog_key(
        correlation["pr_number"], correlation["head_sha"], expires, exception
    )
    if expected_key != correlation["watchdog_key"]:
        return {"action": "skipped", "reason": "correlation_mismatch"}

    active_run, runs_error = find_active_watchdog_run(
        client,
        policy,
        correlation["pr_number"],
        correlation["head_sha"],
        correlation["watchdog_key"],
        workflow_id=workflow_id,
    )
    if active_run is not None and int(active_run.get("id") or 0) != run_id:
        return {"action": "skipped", "reason": "active_watcher_exists"}

    inputs = {
        "pr_number": correlation["pr_number"],
        "head_sha": correlation["head_sha"],
        "expires_at": expires,
        "watchdog_key": correlation["watchdog_key"],
        "chunk": correlation["chunk"],
    }
    evaluation = _evaluate_with_retries(client, policy, pr, now_fn, sleep_fn, security_dir)
    if evaluation["state"] == "failure":
        description = evaluation["description"]
        target_url = evaluation["target_url"]
    else:
        description = f"blocked: break-glass watchdog ended without coverage ({conclusion})"
        target_url = f"https://github.com/{client.repo}/pull/{correlation['pr_number']}"
    if runs_error is not None:
        description = "blocked: break-glass watchdog verification failed"
        target_url = f"https://github.com/{client.repo}/pull/{correlation['pr_number']}"
    outcome = publish_status(
        client,
        policy,
        correlation["head_sha"],
        "failure",
        description,
        target_url,
        pr_number=correlation["pr_number"],
        evaluation_started_at=iso_now(),
        only_if_changed=True,
    )
    return {
        "action": "published" if outcome == "published" else "skipped",
        "outcome": outcome,
        "state": "failure",
        "description": description,
        "conclusion": conclusion,
        "reason": "watchdog_abnormal_conclusion",
        "run_id": run_id,
    }


def _write_github_output(env: dict, result: dict) -> None:
    path = env.get("GITHUB_OUTPUT")
    if not path:
        return
    keys = (
        "action",
        "reason",
        "pr_number",
        "head_sha",
        "expires_at",
        "watchdog_key",
        "chunk",
        "next_chunk",
        "confirmed",
        "run_id",
        "outcome",
        "error",
    )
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
    parser.add_argument(
        "--mode",
        choices=("watch", "publish", "dispatch", "finalize", "supervise"),
        default="watch",
    )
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
    now_fn = now_fn or utcnow
    sleep_fn = sleep_fn or time.sleep
    client = client or GitHubClient()

    if args.mode == "supervise":
        event_name, event = load_event(active_env)
        result = run_supervise(
            client,
            policy,
            event_name=event_name,
            event=event,
            now_fn=now_fn,
            sleep_fn=sleep_fn,
            security_dir=security_dir,
        )
        if args.output_path:
            atomic_write_json(Path(args.output_path), result)
        _write_github_output(active_env, result)
        print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
        return 1 if result.get("action") == "error" else 0

    try:
        inputs = validate_inputs(active_env, max_chunks)
    except PipelineError as exc:
        errors = [part for part in str(exc).split("; ") if part]
        print(json.dumps({"action": "invalid_input", "errors": errors}))
        return 2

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
            security_dir=security_dir,
        )
        return_code = 0
    elif args.mode == "publish":
        result = run_publish(
            client,
            policy,
            inputs,
            now_fn=now_fn,
            sleep_fn=sleep_fn,
            reason=str(active_env.get("WATCHDOG_REASON") or "") or None,
            security_dir=security_dir,
        )
        return_code = 0
    elif args.mode == "dispatch":
        if current_run_id is None or current_run_id <= 0:
            print(json.dumps({"action": "invalid_input", "errors": ["WATCHDOG_RUN_ID must be a positive integer"]}))
            return 2
        descriptor = {
            "pr_number": inputs["pr_number"],
            "head_sha": inputs["head_sha"],
            "expires_at": inputs["expires_at"],
            "watchdog_key": inputs["watchdog_key"],
            "chunk": inputs["chunk"],
        }
        result = dispatch_and_confirm_watchdog(
            client,
            policy,
            descriptor,
            sleep_fn=sleep_fn,
            allow_existing=False,
            current_run_id=current_run_id,
            require_current_identity=True,
        )
        result = {**result, "action": "dispatched" if result.get("confirmed") else "dispatch_failed"}
        return_code = 0 if result.get("confirmed") else 1
    else:  # finalize
        result = run_finalize(
            client,
            policy,
            inputs,
            watch_result=str(active_env.get("WATCHDOG_WATCH_RESULT") or ""),
            publish_result=str(active_env.get("WATCHDOG_PUBLISH_RESULT") or ""),
            chain_result=str(active_env.get("WATCHDOG_CHAIN_RESULT") or ""),
            watch_action=str(active_env.get("WATCHDOG_WATCH_ACTION") or ""),
            watch_reason=str(active_env.get("WATCHDOG_WATCH_REASON") or ""),
            now_fn=now_fn,
            sleep_fn=sleep_fn,
            security_dir=security_dir,
        )
        return_code = 0
    if args.output_path:
        atomic_write_json(Path(args.output_path), result)
    _write_github_output(active_env, result)
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
