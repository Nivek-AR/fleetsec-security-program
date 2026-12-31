#!/usr/bin/env python3
"""Reconstruct the AssumeRole chain for the FleetSec incident from CloudTrail events.

Input is the JSON output of `aws cloudtrail lookup-events` per region. Each
`Events[].CloudTrailEvent` member is serialized JSON text and is decoded before
analysis. The algorithm is an order-independent iterative transitive closure to a
fixed point over three separate sets:

* principal_arns: exact ARNs of the incident IAM users (seed, including the IAM path)
  plus `responseElements.assumedRoleUser.arn` from chain hops;
* access_key_ids: `responseElements.credentials.accessKeyId` issued in chain hops;
* role_arns: `requestParameters.roleArn` of successful chain hops (inventory and
  revocation scope only, never a propagation criterion).

Only an AssumeRole whose `userIdentity.arn` is exactly in principal_arns or whose
`userIdentity.accessKeyId` is in access_key_ids enters the chain. Only a successful
AssumeRole (no errorCode, with credentials.accessKeyId and assumedRoleUser.arn)
propagates the chain and adds a role to the inventory. Failed AssumeRole calls from
chain identities are recorded as attempts, not as issued sessions or roles to revoke.

Event identity is the internal `eventID` field of the decoded `CloudTrailEvent` JSON.
A missing internal eventID or a wrapper `EventId` that differs from it is recorded as
a limitation and the record is excluded. Identical duplicates (same internal eventID
and same content) are processed once without marking the reconstruction incomplete;
same internal eventID with different content is an identity anomaly recorded as a
limitation and every occurrence is excluded from propagation.

The script reads only the fields it needs and never writes or prints session tokens or
other secrets. It uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ACCOUNT_RE = re.compile(r"^arn:[^:]+:(?:iam|sts)::(\d{12}):")
ROLE_ARN_RE = re.compile(r"^arn:[^:]+:iam::(\d{12}):role/.+$")
MAX_EVENTS_PER_REGION = 100000


def parse_region_arg(value: str, flag: str) -> tuple[str, str]:
    if "=" not in value:
        raise argparse.ArgumentTypeError(f"{flag} expects REGION=VALUE, got {value!r}")
    region, rest = value.split("=", 1)
    if not region.strip():
        raise argparse.ArgumentTypeError(f"{flag} requires a non-empty region")
    return region.strip(), rest


def parse_events_arg(value: str) -> tuple[str, Path]:
    region, path = parse_region_arg(value, "--events")
    if not path:
        raise argparse.ArgumentTypeError("--events requires a file path after REGION=")
    return region, Path(path)


def account_of(arn: str | None) -> str | None:
    if not isinstance(arn, str):
        return None
    match = ACCOUNT_RE.match(arn)
    return match.group(1) if match else None


def limitation(region: str, event_id: str | None, reason: str) -> dict:
    return {"region": region, "event_id": event_id, "reason": reason}


def canonical_event_signature(decoded: dict) -> str:
    return json.dumps(decoded, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def decode_region_events(region: str, path: Path, limitations: list[dict]) -> tuple[list[dict], bool]:
    """Decode one lookup-events file into identity-checked CloudTrail events.

    The boolean is False when the file cannot be used as a CloudTrail lookup-events
    response (region gap), and True otherwise.
    """
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        limitations.append(limitation(region, None, "events file unreadable or invalid JSON"))
        return [], False

    if not isinstance(payload, dict) or not isinstance(payload.get("Events"), list):
        limitations.append(limitation(region, None, "missing or invalid Events list"))
        return [], False

    events = payload["Events"]
    if len(events) > MAX_EVENTS_PER_REGION:
        limitations.append(limitation(region, None, "events file exceeds the supported event count"))
        return [], False

    entries: list[dict] = []
    for wrapper in events:
        wrapper_event_id = wrapper.get("EventId") if isinstance(wrapper, dict) else None
        if not isinstance(wrapper_event_id, str) or not wrapper_event_id:
            wrapper_event_id = None
        if not isinstance(wrapper, dict) or not isinstance(wrapper.get("CloudTrailEvent"), str):
            limitations.append(limitation(region, wrapper_event_id, "missing or non-string CloudTrailEvent"))
            continue
        try:
            decoded = json.loads(wrapper["CloudTrailEvent"])
        except json.JSONDecodeError:
            limitations.append(limitation(region, wrapper_event_id, "CloudTrailEvent is not valid JSON"))
            continue
        if not isinstance(decoded, dict):
            limitations.append(limitation(region, wrapper_event_id, "CloudTrailEvent is not a JSON object"))
            continue

        internal_event_id = decoded.get("eventID")
        if not isinstance(internal_event_id, str) or not internal_event_id:
            limitations.append(limitation(region, wrapper_event_id, "missing internal eventID"))
            continue
        wrapper_mismatch = wrapper_event_id != internal_event_id
        if wrapper_mismatch:
            limitations.append(
                limitation(
                    region,
                    internal_event_id,
                    (
                        f"wrapper EventId {wrapper_event_id!r} differs from "
                        f"internal eventID {internal_event_id!r}"
                    ),
                )
            )

        entries.append(
            {
                "region": region,
                "event_id": internal_event_id,
                "decoded": decoded,
                "signature": canonical_event_signature(decoded),
                "invalid_wrapper": wrapper_mismatch,
            }
        )
    return entries, True


def normalize_assume_role(entry: dict, limitations: list[dict]) -> dict | None:
    region = entry["region"]
    event_id = entry["event_id"]
    decoded = entry["decoded"]

    event_source = decoded.get("eventSource")
    event_name = decoded.get("eventName")
    if not isinstance(event_source, str):
        limitations.append(limitation(region, event_id, "missing eventSource"))
        return None
    if not isinstance(event_name, str):
        limitations.append(limitation(region, event_id, "missing eventName"))
        return None
    if event_source != "sts.amazonaws.com" or event_name != "AssumeRole":
        return None

    user_identity = decoded.get("userIdentity")
    if not isinstance(user_identity, dict):
        limitations.append(limitation(region, event_id, "missing userIdentity object"))
        return None
    user_arn = user_identity.get("arn")
    user_access_key_id = user_identity.get("accessKeyId")
    user_arn = user_arn if isinstance(user_arn, str) and user_arn else None
    user_access_key_id = (
        user_access_key_id
        if isinstance(user_access_key_id, str) and user_access_key_id
        else None
    )
    if not user_arn and not user_access_key_id:
        limitations.append(limitation(region, event_id, "userIdentity without arn or accessKeyId"))
        return None

    request_parameters = decoded.get("requestParameters")
    role_arn = (
        request_parameters.get("roleArn") if isinstance(request_parameters, dict) else None
    )
    role_arn = role_arn if isinstance(role_arn, str) and role_arn else None

    error_code = decoded.get("errorCode")
    error_code = error_code if isinstance(error_code, str) and error_code else None

    response_elements = decoded.get("responseElements")
    credentials = response_elements.get("credentials") if isinstance(response_elements, dict) else None
    issued_access_key_id = (
        credentials.get("accessKeyId") if isinstance(credentials, dict) else None
    )
    issued_access_key_id = (
        issued_access_key_id
        if isinstance(issued_access_key_id, str) and issued_access_key_id
        else None
    )
    assumed_role_user = (
        response_elements.get("assumedRoleUser") if isinstance(response_elements, dict) else None
    )
    assumed_role_arn = (
        assumed_role_user.get("arn") if isinstance(assumed_role_user, dict) else None
    )
    assumed_role_arn = (
        assumed_role_arn if isinstance(assumed_role_arn, str) and assumed_role_arn else None
    )

    if error_code is None and (issued_access_key_id is None or assumed_role_arn is None):
        limitations.append(
            limitation(
                region,
                event_id,
                "successful AssumeRole missing credentials.accessKeyId or assumedRoleUser.arn",
            )
        )
        return None

    if role_arn is None:
        limitations.append(limitation(region, event_id, "missing requestParameters.roleArn"))
        if error_code is not None:
            return None

    event_time = decoded.get("eventTime")
    event_time = event_time if isinstance(event_time, str) else None

    return {
        "region": region,
        "event_id": event_id,
        "event_time": event_time,
        "user_arn": user_arn,
        "user_access_key_id": user_access_key_id,
        "role_arn": role_arn,
        "assumed_role_arn": assumed_role_arn,
        "issued_access_key_id": issued_access_key_id,
        "error_code": error_code,
        "successful": error_code is None,
    }


def analyze(
    seed_arns: list[str],
    event_sources: list[tuple[str, Path]],
    failed_regions: list[str],
    expected_regions: list[str],
) -> dict:
    seed_set = {arn.strip() for arn in seed_arns if arn and arn.strip()}
    if not seed_set:
        raise ValueError("at least one non-empty --seed-arn is required")

    limitations: list[dict] = []
    entries: list[dict] = []
    processed_regions: list[str] = []
    region_failed: set[str] = {region for region in failed_regions if region}

    for region, path in event_sources:
        region_entries, usable = decode_region_events(region, path, limitations)
        if usable:
            processed_regions.append(region)
            entries.extend(region_entries)
        else:
            region_failed.add(region)

    entries_by_event_id: dict[str, list[dict]] = {}
    for entry in entries:
        entries_by_event_id.setdefault(entry["event_id"], []).append(entry)

    resolved_entries: list[dict] = []
    for event_id in sorted(entries_by_event_id):
        occurrences = entries_by_event_id[event_id]
        if len({occurrence["signature"] for occurrence in occurrences}) > 1:
            conflict_regions = sorted({occurrence["region"] for occurrence in occurrences})
            limitations.append(
                limitation(
                    ",".join(conflict_regions),
                    event_id,
                    (
                        f"identity anomaly: same internal eventID {event_id!r} "
                        "with different content; all occurrences excluded"
                    ),
                )
            )
            continue
        valid_occurrences = [item for item in occurrences if not item["invalid_wrapper"]]
        if not valid_occurrences:
            continue
        resolved_entries.append(min(valid_occurrences, key=lambda item: item["region"]))

    records: list[dict] = []
    for entry in sorted(resolved_entries, key=lambda item: (item["region"], item["event_id"])):
        record = normalize_assume_role(entry, limitations)
        if record is not None:
            records.append(record)

    seed_accounts = {account for arn in seed_set if (account := account_of(arn))}
    expected = {region for region in expected_regions if region}
    queried_regions = sorted(
        expected
        | region_failed
        | {region for region, _ in event_sources}
        | set(processed_regions)
    )
    missing_regions = sorted(expected - set(processed_regions) - region_failed)

    principal_arns: set[str] = set(seed_set)
    access_key_ids: set[str] = set()
    role_arns: set[str] = set()
    matched_successes: set[int] = set()

    changed = True
    while changed:
        changed = False
        for index, record in enumerate(records):
            identity_matches = (
                (record["user_arn"] is not None and record["user_arn"] in principal_arns)
                or (
                    record["user_access_key_id"] is not None
                    and record["user_access_key_id"] in access_key_ids
                )
            )
            if not identity_matches or not record["successful"]:
                continue
            if index not in matched_successes:
                matched_successes.add(index)
                changed = True
            if record["issued_access_key_id"] not in access_key_ids:
                access_key_ids.add(record["issued_access_key_id"])
                changed = True
            if record["assumed_role_arn"] not in principal_arns:
                principal_arns.add(record["assumed_role_arn"])
                changed = True
            if record["role_arn"] is not None and record["role_arn"] not in role_arns:
                role_arns.add(record["role_arn"])
                changed = True

    attempts: list[dict] = []
    for record in records:
        if record["successful"]:
            continue
        identity_matches = (
            (record["user_arn"] is not None and record["user_arn"] in principal_arns)
            or (
                record["user_access_key_id"] is not None
                and record["user_access_key_id"] in access_key_ids
            )
        )
        if not identity_matches:
            continue
        attempts.append(
            {
                "region": record["region"],
                "event_id": record["event_id"],
                "event_time": record["event_time"],
                "user_identity_arn": record["user_arn"],
                "user_identity_access_key_id": record["user_access_key_id"],
                "role_arn": record["role_arn"],
                "error_code": record["error_code"],
            }
        )

    role_inventory: list[dict] = []
    escalations: list[dict] = []
    local_role_names: set[str] = set()
    cross_account_role_arns: set[str] = set()

    role_events: dict[str, list[dict]] = {}
    for index in matched_successes:
        record = records[index]
        if record["role_arn"] is not None:
            role_events.setdefault(record["role_arn"], []).append(record)

    for role_arn in sorted(role_arns):
        match = ROLE_ARN_RE.match(role_arn)
        role_account = match.group(1) if match else None
        cross_account = bool(role_account and seed_accounts and role_account not in seed_accounts)
        role_inventory.append(
            {
                "role_arn": role_arn,
                "account_id": role_account,
                "cross_account": cross_account,
                "local_policy_not_applied": cross_account,
            }
        )
        if cross_account:
            cross_account_role_arns.add(role_arn)
            escalations.append(
                {
                    "role_arn": role_arn,
                    "account_id": role_account,
                    "action": "escalate_to_other_account_incident_response",
                    "local_policy_not_applied": True,
                    "source_event_ids": sorted(
                        event["event_id"]
                        for event in role_events.get(role_arn, [])
                        if event["event_id"]
                    ),
                }
            )
        else:
            if match:
                local_role_names.add(role_arn.rsplit("/", 1)[-1])
            else:
                limitations.append(
                    limitation(
                        record_region_for_role(role_events.get(role_arn, [])),
                        None,
                        f"roleArn is not an IAM role ARN: {role_arn}",
                    )
                )

    chain_hops = []
    for index in sorted(matched_successes):
        record = records[index]
        chain_hops.append(
            {
                "region": record["region"],
                "event_id": record["event_id"],
                "event_time": record["event_time"],
                "user_identity_arn": record["user_arn"],
                "user_identity_access_key_id": record["user_access_key_id"],
                "role_arn": record["role_arn"],
                "assumed_role_arn": record["assumed_role_arn"],
                "issued_access_key_id": record["issued_access_key_id"],
            }
        )
    chain_hops.sort(
        key=lambda item: (
            item["event_time"] or "",
            item["region"],
            item["event_id"] or "",
            item["role_arn"] or "",
        )
    )
    attempts.sort(
        key=lambda item: (
            item["event_time"] or "",
            item["region"],
            item["event_id"] or "",
            item["role_arn"] or "",
        )
    )
    limitations.sort(
        key=lambda item: (
            item["region"],
            item["event_id"] or "",
            item["reason"],
        )
    )

    incomplete = bool(region_failed or missing_regions or limitations)
    return {
        "reconstruction_status": "incomplete" if incomplete else "complete",
        "reconstruction_complete": not incomplete,
        "reconstruction_message": (
            "reconstrucción incompleta" if incomplete else "reconstrucción completa"
        ),
        "regions_queried": queried_regions,
        "regions_processed": sorted(set(processed_regions)),
        "regions_failed": sorted(region_failed),
        "regions_missing": missing_regions,
        "principal_arns": sorted(principal_arns),
        "access_key_ids": sorted(access_key_ids),
        "role_arns": sorted(role_arns),
        "local_role_names": sorted(local_role_names),
        "cross_account_role_arns": sorted(cross_account_role_arns),
        "role_inventory": role_inventory,
        "escalations": sorted(escalations, key=lambda item: item["role_arn"]),
        "attempts": attempts,
        "limitations": limitations,
        "chain_hops": chain_hops,
    }


def record_region_for_role(events: list[dict]) -> str:
    if events:
        return events[0]["region"]
    return "unknown"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--seed-arn",
        action="append",
        default=[],
        help="Exact ARN of an incident IAM user from aws iam get-user (repeatable).",
    )
    parser.add_argument(
        "--events",
        action="append",
        default=[],
        type=parse_events_arg,
        metavar="REGION=PATH",
        help="CloudTrail lookup-events JSON file for a queried region (repeatable).",
    )
    parser.add_argument(
        "--failed-region",
        action="append",
        default=[],
        metavar="REGION",
        help="Region whose lookup-events call failed or was unauthorized (repeatable).",
    )
    parser.add_argument(
        "--expected-region",
        action="append",
        default=[],
        metavar="REGION",
        help="Region that had to be queried; missing ones mark incomplete reconstruction.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = analyze(
            seed_arns=args.seed_arn,
            event_sources=args.events,
            failed_regions=args.failed_region,
            expected_regions=args.expected_region,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
