#!/usr/bin/env python3
"""Build the trusted gate configuration for a Terraform plan gate run.

The base branch policy is authoritative. Candidate changes are accepted only when they are
strict additions (new wildcard exceptions or tolerances with new identities, new fixture
variants or a superset of expected rules on base variants) and when the candidate gate code
still reports every rule expected by every base fixture (base rules are not weakened).
When the base policy has no terraform_gate section (bootstrap) the candidate policy is used
and the caller records policy_source=head-candidate.
"""

from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_policy  # noqa: E402

EXCEPTION_FIELDS = ("resource_type", "policy_kind", "sid", "effect", "actions", "resources", "conditions")


def _norm(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def merge_gate_policy(base_gate: dict[str, Any], candidate_gate: dict[str, Any]) -> dict[str, Any]:
    if base_gate.get("fixtures_manifest") != candidate_gate.get("fixtures_manifest"):
        raise PipelineError("candidate must not change fixtures_manifest")
    base_exceptions = list(base_gate.get("wildcard_exceptions") or [])
    candidate_exceptions = list(candidate_gate.get("wildcard_exceptions") or [])
    base_by_id = {str(entry.get("id")): entry for entry in base_exceptions}
    candidate_by_id = {str(entry.get("id")): entry for entry in candidate_exceptions}
    for exc_id, entry in base_by_id.items():
        candidate_entry = candidate_by_id.get(exc_id)
        if candidate_entry is None or _norm(candidate_entry) != _norm(entry):
            raise PipelineError(f"candidate must not modify or remove base wildcard exception {exc_id}")
    base_identities = {_norm({field: entry.get(field) for field in EXCEPTION_FIELDS}) for entry in base_exceptions}
    added_exceptions: list[dict[str, Any]] = []
    seen_identities = set(base_identities)
    for entry in candidate_exceptions:
        exc_id = str(entry.get("id") or "")
        if exc_id in base_by_id:
            continue
        if not exc_id:
            raise PipelineError("candidate wildcard exception is missing id")
        if not isinstance(entry.get("expected_uses"), int):
            raise PipelineError(f"candidate wildcard exception {exc_id} must declare integer expected_uses")
        identity = _norm({field: entry.get(field) for field in EXCEPTION_FIELDS})
        if identity in seen_identities:
            raise PipelineError(f"candidate wildcard exception {exc_id} duplicates an existing exception identity")
        seen_identities.add(identity)
        added_exceptions.append(entry)
    merged = copy.deepcopy(base_gate)
    merged["wildcard_exceptions"] = base_exceptions + added_exceptions

    base_tolerances = list(base_gate.get("tolerated_unknowns") or [])
    candidate_tolerances = list(candidate_gate.get("tolerated_unknowns") or [])
    base_norms = {_norm(entry) for entry in base_tolerances}
    candidate_norms = {_norm(entry) for entry in candidate_tolerances}
    for entry in base_tolerances:
        if _norm(entry) not in candidate_norms:
            raise PipelineError(
                f"candidate must not modify or remove base tolerated unknown for {entry.get('address')}"
            )
    base_pairs = {
        (str(entry.get("address")), tuple(sorted(str(f) for f in entry.get("fields") or [])))
        for entry in base_tolerances
    }
    added_tolerances: list[dict[str, Any]] = []
    seen_pairs = set(base_pairs)
    for entry in candidate_tolerances:
        if _norm(entry) in base_norms:
            continue
        pair = (str(entry.get("address")), tuple(sorted(str(f) for f in entry.get("fields") or [])))
        if pair in seen_pairs:
            raise PipelineError(
                "candidate tolerance must not add another tolerance for an address/fields pair already covered"
            )
        seen_pairs.add(pair)
        added_tolerances.append(entry)
    merged["tolerated_unknowns"] = base_tolerances + added_tolerances
    return merged


def merge_manifest(base_manifest: dict[str, Any], candidate_manifest: dict[str, Any]) -> dict[str, Any]:
    base_variants = {str(v.get("name")): v for v in base_manifest.get("variants") or []}
    candidate_variants = {str(v.get("name")): v for v in candidate_manifest.get("variants") or []}
    for name, base_variant in base_variants.items():
        candidate_variant = candidate_variants.get(name)
        if candidate_variant is None:
            raise PipelineError(f"candidate manifest must keep base fixture variant {name}")
        if str(candidate_variant.get("expect")) != str(base_variant.get("expect")):
            raise PipelineError(f"candidate fixture variant {name} must keep expect={base_variant.get('expect')}")
        missing = set(str(r) for r in base_variant.get("expected_rules") or []) - set(
            str(r) for r in candidate_variant.get("expected_rules") or []
        )
        if missing:
            raise PipelineError(f"candidate fixture variant {name} removes expected rules: {sorted(missing)}")
    base_hcl = base_manifest.get("hcl_root")
    if isinstance(base_hcl, dict):
        candidate_hcl = candidate_manifest.get("hcl_root")
        if not isinstance(candidate_hcl, dict) or str(candidate_hcl.get("expect")) != str(base_hcl.get("expect")):
            raise PipelineError("candidate manifest must preserve hcl_root expect")
        missing = set(str(r) for r in base_hcl.get("expected_rules") or []) - set(
            str(r) for r in candidate_hcl.get("expected_rules") or []
        )
        if missing:
            raise PipelineError(f"candidate manifest hcl_root removes expected rules: {sorted(missing)}")
    return candidate_manifest


def _load_module(name: str, path: Path, extra_path: Path | None = None):
    if extra_path is not None:
        sys.path.insert(0, str(extra_path))
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise PipelineError(f"cannot load module {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def check_base_rules(base_security_dir: Path, candidate_security_dir: Path, base_manifest: dict[str, Any]) -> None:
    base_policy = load_policy(base_security_dir)
    gate_cfg = base_policy.get("terraform_gate")
    if gate_cfg is None:
        raise PipelineError("base policy has no terraform_gate section")
    base_fixtures = _load_module("base_gate_fixtures", base_security_dir / "terraform_gate_fixtures.py")
    candidate_gate = _load_module(
        "candidate_gate", candidate_security_dir / "terraform_gate.py", extra_path=candidate_security_dir
    )
    for variant in base_manifest.get("variants") or []:
        name = str(variant.get("name"))
        plan = base_fixtures.build_plan(name)
        result = candidate_gate.evaluate_plan(plan, gate_cfg)
        actual = {str(finding["rule"]) for finding in result["findings"]}
        expected = {str(rule) for rule in variant.get("expected_rules") or []}
        if str(variant.get("expect")) == "fail":
            missing = expected - actual
            if missing:
                raise PipelineError(
                    f"candidate gate no longer reports base rule(s) {sorted(missing)} on base fixture {name}"
                )
        elif actual:
            raise PipelineError(
                f"candidate gate reports findings {sorted(actual)} on base passing fixture {name}"
            )


def prepare(base_security_dir: Path, candidate_security_dir: Path, out_dir: Path) -> str:
    base_policy = load_policy(base_security_dir)
    candidate_policy = load_policy(candidate_security_dir)
    base_gate = base_policy.get("terraform_gate")
    candidate_gate = candidate_policy.get("terraform_gate")
    if base_gate is None:
        if candidate_gate is None:
            raise PipelineError("neither base nor candidate policy has a terraform_gate section")
        merged_policy = candidate_policy
        manifest_rel = str(candidate_gate.get("fixtures_manifest") or "fixtures/terraform-gate/manifest.json")
        manifest = json.loads((candidate_security_dir / manifest_rel).read_text(encoding="utf-8"))
        source = "head-candidate"
    else:
        if candidate_gate is None:
            raise PipelineError("candidate policy has no terraform_gate section")
        merged_gate = merge_gate_policy(base_gate, candidate_gate)
        manifest_rel = str(candidate_gate.get("fixtures_manifest") or "fixtures/terraform-gate/manifest.json")
        base_manifest = json.loads(
            (base_security_dir / str(base_gate.get("fixtures_manifest") or manifest_rel)).read_text(encoding="utf-8")
        )
        candidate_manifest = json.loads((candidate_security_dir / manifest_rel).read_text(encoding="utf-8"))
        manifest = merge_manifest(base_manifest, candidate_manifest)
        check_base_rules(base_security_dir, candidate_security_dir, base_manifest)
        merged_policy = copy.deepcopy(base_policy)
        merged_policy["terraform_gate"] = merged_gate
        source = "base-trusted"
    out_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_json(out_dir / "policy.json", merged_policy)
    manifest_path = out_dir / manifest_rel
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(manifest_path, manifest)
    return source


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-security-dir", required=True)
    parser.add_argument("--candidate-security-dir", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    try:
        source = prepare(
            Path(args.base_security_dir).resolve(),
            Path(args.candidate_security_dir).resolve(),
            Path(args.out).resolve(),
        )
    except Exception as exc:  # noqa: BLE001
        print(f"gate policy preparation failed: {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr)
        return 1
    print(f"gate policy source={source} out={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
