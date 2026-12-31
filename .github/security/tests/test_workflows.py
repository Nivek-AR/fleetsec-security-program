#!/usr/bin/env python3
"""Workflow condition, action runtime pin, artifact contract and least-privilege checks."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

import yaml

SECURITY_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SECURITY_DIR.parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"


def load_workflow(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def triggers(data: dict):
    return data.get("on", data.get(True))


class SecurityPolicyWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = load_workflow("security-policy.yml")
        self.jobs = self.workflow["jobs"]

    def test_error_plan_still_runs_dispatch_and_publish_jobs(self):
        dispatch = self.jobs["dispatch-watchdog"]
        publish = self.jobs["publish-status"]
        self.assertIn("always()", dispatch["if"])
        self.assertNotIn("needs.evaluate.result", dispatch["if"])
        self.assertIn("needs.evaluate.outputs.policy_plan", dispatch["if"])
        self.assertIn("has_watchdog", dispatch["if"])
        self.assertIn("always()", publish["if"])
        self.assertNotIn("needs.evaluate.result", publish["if"])
        self.assertNotIn("success()", publish["if"])
        self.assertEqual(publish["needs"], ["evaluate", "dispatch-watchdog"])

    def test_plan_dispatch_publish_steps_and_outputs(self):
        evaluate_steps = self.jobs["evaluate"]["steps"]
        plan_step = next(step for step in evaluate_steps if step.get("id") == "plan")
        self.assertIn("--mode plan", plan_step["run"])
        self.assertIn("--github-output", plan_step["run"])
        self.assertIn("policy_plan", self.jobs["evaluate"]["outputs"])
        dispatch_steps = self.jobs["dispatch-watchdog"]["steps"]
        dispatch_step = next(step for step in dispatch_steps if step.get("id") == "dispatch")
        self.assertIn("--mode dispatch", dispatch_step["run"])
        self.assertIn("POLICY_PLAN", dispatch_step["env"])
        self.assertIn("policy_confirmations", self.jobs["dispatch-watchdog"]["outputs"])
        publish_steps = self.jobs["publish-status"]["steps"]
        publish_step = next(step for step in publish_steps if "--mode publish" in step.get("run", ""))
        self.assertIn("POLICY_PLAN", publish_step["env"])
        self.assertIn("POLICY_CONFIRMATIONS", publish_step["env"])

    def test_write_permissions_are_separated_per_job(self):
        evaluate = self.jobs["evaluate"]["permissions"]
        dispatch = self.jobs["dispatch-watchdog"]["permissions"]
        publish = self.jobs["publish-status"]["permissions"]
        self.assertNotEqual(evaluate.get("statuses"), "write")
        self.assertNotEqual(evaluate.get("actions"), "write")
        self.assertEqual(dispatch.get("actions"), "write")
        self.assertNotEqual(dispatch.get("statuses"), "write")
        self.assertEqual(dispatch.get("contents"), "read")
        self.assertEqual(publish.get("statuses"), "write")
        self.assertNotEqual(publish.get("actions"), "write")

    def test_publish_stage_is_not_gated_on_evaluate_success_for_total_failure_visibility(self):
        publish_job_text = str(self.jobs["publish-status"])
        self.assertIn("always()", publish_job_text)
        self.assertNotIn("needs.evaluate.result == 'success'", publish_job_text)
        dispatch_job_text = str(self.jobs["dispatch-watchdog"])
        self.assertNotIn("needs.evaluate.result == 'success'", dispatch_job_text)

    def test_concurrency_serializes_global_publisher_with_queue(self):
        concurrency = self.workflow.get("concurrency")
        self.assertIsInstance(concurrency, dict)
        self.assertEqual(concurrency.get("group"), "security-policy-publisher")
        self.assertEqual(concurrency.get("queue"), "max")
        self.assertIs(concurrency.get("cancel-in-progress"), False)

    def test_manual_security_scan_dispatch_is_not_a_trusted_event_but_publisher_manual_reevaluation_remains(self):
        policy = json.loads((SECURITY_DIR / "policy.json").read_text(encoding="utf-8"))
        self.assertEqual(
            policy["trusted_workflow"]["allowed_events"],
            ["pull_request", "push", "schedule"],
        )
        scan = load_workflow("security-scan.yml")
        self.assertIn("workflow_dispatch", triggers(scan))
        publisher_triggers = triggers(self.workflow)
        self.assertIn("workflow_dispatch", publisher_triggers)
        self.assertIn("pr_number", publisher_triggers["workflow_dispatch"]["inputs"])


class BreakGlassWatchdogWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = load_workflow("break-glass-watchdog.yml")
        self.jobs = self.workflow["jobs"]

    def test_run_name_carries_correlation_fields(self):
        run_name = self.workflow["run-name"]
        for token in ("inputs.pr_number", "inputs.head_sha", "inputs.watchdog_key", "inputs.chunk"):
            self.assertIn(token, run_name)

    def test_closeout_runs_always_and_write_permissions_are_separated(self):
        self.assertIn("always()", self.jobs["finalize"]["if"])
        finalize = self.jobs["finalize"]["permissions"]
        self.assertEqual(finalize.get("statuses"), "write")
        self.assertNotEqual(finalize.get("actions"), "write")
        chain = self.jobs["chain"]["permissions"]
        self.assertEqual(chain.get("actions"), "write")
        self.assertNotEqual(chain.get("statuses"), "write")
        publish = self.jobs["publish-status"]["permissions"]
        self.assertEqual(publish.get("statuses"), "write")
        self.assertNotEqual(publish.get("actions"), "write")

    def test_chain_dispatches_and_confirms_through_trusted_script(self):
        chain_steps = self.jobs["chain"]["steps"]
        chain_step = next(step for step in chain_steps if "--mode dispatch" in step.get("run", ""))
        self.assertIn("WATCHDOG_CHUNK", chain_step["env"])
        self.assertIn("needs.watch.outputs.next_chunk", chain_step["env"]["WATCHDOG_CHUNK"])
        self.assertEqual(chain_step["env"].get("WATCHDOG_RUN_ID"), "${{ github.run_id }}")
        self.assertIn("GITHUB_TOKEN", chain_step["env"])

    def test_concurrency_groups_by_watchdog_key_and_chunk_without_cancel(self):
        concurrency = self.workflow.get("concurrency")
        self.assertIsInstance(concurrency, dict)
        self.assertEqual(
            concurrency.get("group"),
            "break-glass-watchdog-${{ inputs.watchdog_key }}-${{ inputs.chunk }}",
        )
        self.assertIs(concurrency.get("cancel-in-progress"), False)
        watch_step = next(
            step for step in self.jobs["watch"]["steps"] if "--mode watch" in step.get("run", "")
        )
        self.assertEqual(watch_step["env"].get("WATCHDOG_RUN_ID"), "${{ github.run_id }}")


class SupervisorWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = load_workflow("break-glass-watchdog-supervisor.yml")
        self.jobs = self.workflow["jobs"]

    def test_triggers_on_completed_watchdog_workflow(self):
        trigger = triggers(self.workflow)
        workflow_run = trigger["workflow_run"]
        self.assertEqual(workflow_run["workflows"], ["Break-glass Watchdog"])
        self.assertEqual(workflow_run["types"], ["completed"])

    def test_supervisor_is_main_only_with_statuses_write_only(self):
        job = self.jobs["supervise"]
        permissions = job["permissions"]
        self.assertEqual(permissions.get("statuses"), "write")
        self.assertNotEqual(permissions.get("actions"), "write")
        checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["ref"], "main")
        run_step = next(step for step in job["steps"] if "--mode supervise" in step.get("run", ""))
        self.assertEqual(run_step["env"]["EVENT_NAME"], "${{ github.event_name }}")

    def test_concurrency_pins_event_run_id_without_cancel(self):
        concurrency = self.workflow.get("concurrency")
        self.assertIsInstance(concurrency, dict)
        self.assertEqual(
            concurrency.get("group"),
            "break-glass-watchdog-supervisor-${{ github.event.workflow_run.id }}",
        )
        self.assertIs(concurrency.get("cancel-in-progress"), False)


EXPECTED_ACTION_PINS = {
    # repo/action -> (full commit SHA, official tag, verified runs.using)
    "actions/checkout": ("fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09", "v5.1.0", "node24"),
    "actions/setup-python": ("ece7cb06caefa5fff74198d8649806c4678c61a1", "v6.3.0", "node24"),
    "actions/setup-dotnet": ("26b0ec14cb23fa6904739307f278c14f94c95bf1", "v5.4.0", "node24"),
    "actions/cache/restore": ("caa296126883cff596d87d8935842f9db880ef25", "v5.1.0", "node24"),
    "actions/cache/save": ("caa296126883cff596d87d8935842f9db880ef25", "v5.1.0", "node24"),
    "actions/upload-artifact": ("b7c566a772e6b6bfb58ed0dc250532a479d7789f", "v6.0.0", "node24"),
    "actions/download-artifact": ("37930b1c2abaa49bbe596cd826c3c89aef350131", "v7.0.0", "node24"),
}
NODE20_FORBIDDEN_SHAS = {
    "11d5960a326750d5838078e36cf38b85af677262",
    "a26af69be951a213d495a4c3e4e4022e16d87065",
    "67a3573c9a986a3f9c594539f4ab511d57bb3ce9",
    "0057852bfaa89a56745cba8c7296529d2fc39830",
    "ea165f8d65b6e75b540449e92b4886f43607fa02",
    "d3f86a106a0bac45b974a628896c90dbdf5c8093",
}
EXPECTED_JOB_NAMES = {
    "break-glass-watchdog-supervisor.yml": ["supervise"],
    "break-glass-watchdog.yml": ["watch", "publish-status", "chain", "finalize"],
    "security-critical-issues.yml": ["publish-critical"],
    "security-medium-issues.yml": ["publish-medium"],
    "security-policy.yml": ["evaluate", "dispatch-watchdog", "publish-status"],
    "security-scan.yml": [
        "build-and-test",
        "semgrep",
        "trivy-fs",
        "sbom",
        "image-pin-check",
        "trivy-image",
        "checkov",
        "terraform",
        "gitleaks",
        "expected-detection",
        "dast-zap",
        "python-static",
        "policy-evaluator",
    ],
}
USES_LINE_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*(?P<ref>[^\s#]+)(?:\s+#\s*(?P<tag>\S+))?\s*$")


def workflow_files() -> list[Path]:
    return sorted(WORKFLOWS.glob("*.yml"))


def action_steps(workflow: dict):
    for job_name, job in workflow["jobs"].items():
        for step in job.get("steps", []):
            if step.get("uses"):
                yield job_name, step


class ActionRuntimePinTests(unittest.TestCase):
    def test_all_actions_are_pinned_to_verified_node24_shas_with_tag_comment(self):
        seen: set[str] = set()
        for path in workflow_files():
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
                if not re.match(r"^\s*(?:-\s*)?uses:", line):
                    continue
                match = USES_LINE_RE.match(line)
                self.assertIsNotNone(match, f"{path.name}:{lineno}: malformed uses line: {line}")
                ref = match.group("ref")
                repo, sep, sha = ref.partition("@")
                self.assertEqual(sep, "@", f"{path.name}:{lineno}: missing @: {ref}")
                self.assertIn(repo, EXPECTED_ACTION_PINS, f"unexpected Action {repo} at {path.name}:{lineno}")
                expected_sha, expected_tag, runtime = EXPECTED_ACTION_PINS[repo]
                self.assertEqual(runtime, "node24")
                self.assertRegex(sha, r"^[0-9a-f]{40}$", f"{path.name}:{lineno}: not a full 40-char SHA: {ref}")
                self.assertEqual(sha, expected_sha, f"{path.name}:{lineno}: {repo} regression or wrong SHA")
                self.assertEqual(match.group("tag"), expected_tag, f"{path.name}:{lineno}: missing/wrong tag comment")
                seen.add(repo)
        self.assertEqual(seen, set(EXPECTED_ACTION_PINS))

    def test_no_node20_pins_and_no_unpinned_action_refs(self):
        for path in workflow_files():
            text = path.read_text(encoding="utf-8")
            for sha in NODE20_FORBIDDEN_SHAS:
                self.assertNotIn(sha, text, f"{path.name} reintroduced node20 Action SHA {sha}")
            for lineno, line in enumerate(text.splitlines(), start=1):
                if not re.match(r"^\s*(?:-\s*)?uses:", line):
                    continue
                ref = USES_LINE_RE.match(line).group("ref")
                self.assertRegex(ref, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$", f"{path.name}:{lineno}: unpinned Action ref {ref}")

    def test_six_workflows_and_all_job_names_are_preserved(self):
        self.assertEqual([p.name for p in workflow_files()], sorted(EXPECTED_JOB_NAMES))
        self.assertEqual(len(EXPECTED_JOB_NAMES), 6)
        for name, expected_jobs in EXPECTED_JOB_NAMES.items():
            self.assertEqual(list(load_workflow(name)["jobs"].keys()), expected_jobs, name)

    def test_checkout_persist_credentials_false_and_privileged_workflows_pin_main(self):
        privileged = {
            "security-policy.yml",
            "break-glass-watchdog.yml",
            "break-glass-watchdog-supervisor.yml",
            "security-medium-issues.yml",
            "security-critical-issues.yml",
        }
        for path in workflow_files():
            workflow = load_workflow(path.name)
            for job_name, step in action_steps(workflow):
                if not step["uses"].startswith("actions/checkout@"):
                    continue
                with_ = step.get("with") or {}
                self.assertIs(with_.get("persist-credentials"), False, f"{path.name}:{job_name}")
                if path.name in privileged:
                    self.assertEqual(with_.get("ref"), "main", f"{path.name}:{job_name}")
                    self.assertNotIn("allow-unsafe-pr-checkout", with_)

    def test_setup_dotnet_global_json_is_valid_for_v5_validation(self):
        global_json = json.loads((REPO_ROOT / "global.json").read_text(encoding="utf-8"))
        sdk = global_json["sdk"]
        self.assertRegex(sdk["version"], r"^\d+\.\d+\.\d+$")
        self.assertEqual(sdk["rollForward"], "latestPatch")
        workflow = load_workflow("security-scan.yml")
        step = next(step for _, step in action_steps(workflow) if step["uses"].startswith("actions/setup-dotnet@"))
        self.assertEqual(step["with"]["global-json-file"], "global.json")


class ArtifactAndCacheContractTests(unittest.TestCase):
    def setUp(self):
        self.workflow = load_workflow("security-scan.yml")
        self.policy = json.loads((SECURITY_DIR / "policy.json").read_text(encoding="utf-8"))

    def test_uploaded_artifacts_match_policy_and_are_consumed_by_evaluator(self):
        uploads: dict[str, list[dict]] = {}
        downloads: list[dict] = []
        for job_name, job in self.workflow["jobs"].items():
            for step in job.get("steps", []):
                uses = step.get("uses", "")
                if uses.startswith("actions/upload-artifact@"):
                    with_ = step.get("with") or {}
                    self.assertEqual(with_.get("if-no-files-found"), "ignore", job_name)
                    self.assertEqual(with_.get("retention-days"), 14, job_name)
                    uploads.setdefault(job_name, []).append(with_)
                if uses.startswith("actions/download-artifact@"):
                    downloads.append(step)
        required = {job["name"]: job["artifact"] for job in self.policy["required_jobs"]}
        for job_name, artifact in required.items():
            self.assertIn(job_name, uploads)
            steps = [w for w in uploads[job_name] if w.get("name") == artifact]
            self.assertEqual(len(steps), 1, f"{job_name}: artifact {artifact}")
            self.assertEqual(steps[0].get("path"), f"{artifact}/report.json")
            self.assertTrue(artifact.endswith("-report"))
        self.assertEqual(self.policy["extra_artifacts"], ["sbom"])
        sbom_upload = [w for w in uploads["sbom"] if w.get("name") == "sbom"]
        self.assertEqual(len(sbom_upload), 1)
        self.assertEqual(sbom_upload[0].get("path"), "sbom-artifact/sbom.cdx.json")
        self.assertIn("zap-coverage", [w.get("name") for w in uploads["dast-zap"]])

        self.assertEqual(len(downloads), 2)
        for step in downloads:
            self.assertIs(step.get("continue-on-error"), True)
            with_ = step.get("with") or {}
            self.assertNotIn("artifact-ids", with_)
            self.assertNotIn("merge-multiple", with_)
            self.assertNotIn("archive", with_)
        self.assertEqual(downloads[0]["with"], {"pattern": "*-report", "path": "reports"})
        self.assertEqual(downloads[1]["with"], {"name": "sbom", "path": "reports/sbom"})
        for job_name, artifact in required.items():
            if job_name == "policy-evaluator":
                continue
            self.assertTrue(artifact.endswith("-report"))
            self.assertEqual(artifact.rsplit("/", 1)[-1], artifact)
        self.assertEqual(sbom_upload[0]["path"].rsplit("/", 1)[-1], "sbom.cdx.json")

    def test_cache_restore_save_paths_ids_and_guards_are_preserved(self):
        expected_prefixes = {
            "~/.nuget/packages": "nuget-${{ runner.os }}-",
            "~/.cache/pip": "pip-${{ runner.os }}-3.12-",
            "~/.cache/fleetsec-tools": "",
        }
        expected_tool_key = {
            "~/.cache/fleetsec-tools": ("trivy-0.77.0-${{ runner.os }}-x64", "gitleaks-8.30.1-${{ runner.os }}-x64"),
        }
        for job_name, job in self.workflow["jobs"].items():
            restores = []
            saves = []
            for step in job.get("steps", []):
                uses = step.get("uses", "")
                if uses.startswith("actions/cache/restore@"):
                    self.assertTrue(step.get("id"), f"{job_name}: cache/restore requires id")
                    restores.append(step)
                elif uses.startswith("actions/cache/save@"):
                    saves.append(step)
            if not restores and not saves:
                continue
            self.assertEqual(len(restores), len(saves), job_name)
            restore_by_path = {r["with"]["path"]: r for r in restores}
            self.assertEqual({s["with"]["path"] for s in saves}, set(restore_by_path), job_name)
            for restore in restores:
                with_ = restore["with"]
                path = with_["path"]
                self.assertIn(path, expected_prefixes, job_name)
                if path == "~/.cache/fleetsec-tools":
                    self.assertIn(with_["key"], expected_tool_key[path], job_name)
                else:
                    self.assertTrue(with_["key"].startswith(expected_prefixes[path]), job_name)
            for save in saves:
                with_ = save["with"]
                path = with_["path"]
                restore_id = restore_by_path[path]["id"]
                self.assertEqual(with_["key"], restore_by_path[path]["with"]["key"], job_name)
                self.assertIn(f"steps.{restore_id}.outputs.cache-hit", save.get("if", ""), job_name)
                self.assertTrue(with_["key"].startswith(expected_prefixes[path]), job_name)

    def test_build_and_test_pip_cache_uses_exact_versioned_key_for_restore_and_save(self):
        steps = self.workflow["jobs"]["build-and-test"]["steps"]
        restore = next(
            step
            for step in steps
            if step.get("id") == "pip-cache"
            and str(step.get("uses") or "").startswith("actions/cache/restore@")
        )
        save = next(
            step
            for step in steps
            if str(step.get("uses") or "").startswith("actions/cache/save@")
            and (step.get("with") or {}).get("path") == "~/.cache/pip"
        )
        expected_key = "pip-${{ runner.os }}-3.12-pyyaml-6.0.3-ruff-0.17.8"
        self.assertEqual(restore["with"]["key"], expected_key)
        self.assertEqual(save["with"]["key"], expected_key)
        self.assertNotIn("restore-keys", restore["with"])
        self.assertIn("steps.pip-cache.outputs.cache-hit != 'true'", save.get("if", ""))


class TerraformJobContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = load_workflow("security-scan.yml")
        self.job = self.workflow["jobs"]["terraform"]
        self.script_text = "\n".join(str(step.get("run") or "") for step in self.job["steps"])
        self.policy = json.loads((SECURITY_DIR / "policy.json").read_text(encoding="utf-8"))

    def test_terraform_job_is_required_without_break_glass(self) -> None:
        entry = next(j for j in self.policy["required_jobs"] if j["name"] == "terraform")
        self.assertEqual(entry["artifact"], "terraform-report")
        self.assertEqual(entry["tool"], "terraform-gate")
        self.assertIs(entry["allow_break_glass"], False)
        self.assertIn("terraform", self.workflow["jobs"]["policy-evaluator"]["needs"])

    def test_terraform_job_runs_fmt_init_validate_test_offline_plan_and_gate(self) -> None:
        for token in (
            "terraform fmt -check -recursive -diff modules/security-baseline infra/staging",
            "init -backend=false -input=false -lockfile=readonly",
            "terraform -chdir=modules/security-baseline validate",
            "terraform -chdir=infra/staging validate",
            "terraform -chdir=modules/security-baseline test",
            "sudo -n unshare -n -- bash",
            '--security-dir "${{ steps.gate.outputs.dir }}"',
            "--plan-fixtures",
            ".security-config/.github/security/check_port_variable_checkov.py",
            "trusted_config.py --dest .security-config",
            "gate_policy_selection.json",
            "--base-security-dir .security-config/.github/security",
            "--metadata-out gate-config/policy-metadata.json",
            "--summary-out gate-config/policy-summary.md",
            "--gate-policy-source",
            "--policy-metadata gate-config/policy-metadata.json",
            "GITHUB_STEP_SUMMARY",
        ):
            self.assertIn(token, self.script_text, token)

    def test_terraform_offline_plan_supplies_placeholder_certificate_variables(self) -> None:
        for token in (
            "-var hosted_zone_id=Z0123456789ABCDEFGHIJ",
            "-var viewer_domain_name=app.fleetsec.example.test",
            "-var origin_domain_name=origin.fleetsec.example.test",
            "-var cloudfront_prefix_list_id=pl-0a1b2c3d4e5f67890",
        ):
            self.assertIn(token, self.script_text, token)

    def test_terraform_job_has_no_cloud_credentials_or_write_permissions(self) -> None:
        job_text = str(self.job)
        self.assertNotIn("secrets.", job_text)
        self.assertNotIn("id-token", job_text)
        self.assertNotIn("permissions", self.job)
        self.assertNotIn("AKIA", job_text)

    def test_terraform_job_runs_gate_policy_from_base_copy_when_present_else_head_bootstrap(self) -> None:
        select = next(step for step in self.job["steps"] if step.get("id") == "policy")
        self.assertIn("trusted_config.py --dest .security-config", select["run"])
        self.assertIn("gate_policy_selection.json", select["run"])
        self.assertIn("gate_policy_script", select["run"])
        self.assertIn("gate_policy_source", select["run"])
        prepare = next(step for step in self.job["steps"] if step.get("id") == "gate")
        self.assertIn('"${{ steps.policy.outputs.gate_policy_script }}"', prepare["run"])
        self.assertNotIn("python .github/security/gate_policy.py --base-security-dir", prepare["run"])
        self.assertIn("--gate-policy-source", prepare["run"])
        self.assertIn("policy-metadata.json", prepare["run"])
        self.assertIn("GITHUB_STEP_SUMMARY", prepare["run"])
        run_gate = next(
            step for step in self.job["steps"] if "terraform_gate.py --plan" in str(step.get("run") or "")
        )
        self.assertIn("--gate-policy-source", run_gate["run"])
        self.assertIn("--policy-source", run_gate["run"])
        self.assertIn("--policy-metadata gate-config/policy-metadata.json", run_gate["run"])

    def test_trivy_image_job_scans_and_storage_tests_the_same_built_image_id(self) -> None:
        job = self.workflow["jobs"]["trivy-image"]
        steps = job["steps"]
        image_step = next(step for step in steps if step.get("id") == "image")
        self.assertIn("docker image inspect", image_step["run"])
        scan_step = next(step for step in steps if "trivy image" in str(step.get("run") or ""))
        self.assertIn("${{ steps.image.outputs.id }}", scan_step["run"])
        storage_step = next(step for step in steps if "ecs_task_ephemeral_storage.py" in str(step.get("run") or ""))
        self.assertIn("--image \"${{ steps.image.outputs.id }}\"", storage_step["run"])
        self.assertIn("--no-build", storage_step["run"])
        self.assertEqual(
            list(self.workflow["jobs"].keys()),
            [
                "build-and-test",
                "semgrep",
                "trivy-fs",
                "sbom",
                "image-pin-check",
                "trivy-image",
                "checkov",
                "terraform",
                "gitleaks",
                "expected-detection",
                "dast-zap",
                "python-static",
                "policy-evaluator",
            ],
        )

    def test_checkov_job_runs_trusted_base_script_and_policy(self) -> None:
        workflow_text = (REPO_ROOT / ".github/workflows/security-scan.yml").read_text(encoding="utf-8")
        self.assertIn(
            ".security-config/.github/security/run_checkov.py --security-dir .security-config/.github/security",
            workflow_text,
        )
        self.assertNotIn("python .github/security/run_checkov.py", workflow_text)

    def test_privileged_publisher_workflow_checks_out_main_in_every_job(self) -> None:
        workflow = yaml.safe_load((REPO_ROOT / ".github/workflows/security-policy.yml").read_text(encoding="utf-8"))
        for name, job in workflow["jobs"].items():
            checkouts = [
                step for step in job["steps"]
                if str(step.get("uses") or "").startswith("actions/checkout@")
            ]
            self.assertTrue(checkouts, name)
            for step in checkouts:
                self.assertEqual((step.get("with") or {}).get("ref"), "main", name)

    def test_port_variable_checkov_step_uses_real_exit_code_and_validates_complete_json(self) -> None:
        step = next(
            step
            for step in self.job["steps"]
            if "Checkov on the port-variable fixture" in str(step.get("name") or "")
        )
        run = step["run"]
        self.assertIn("code=$?", run)
        self.assertIn('--returncode "${code}"', run)
        self.assertIn(".security-config/.github/security/check_port_variable_checkov.py", run)
        self.assertIn("--raw gate-generated/port-variable-checkov-raw.json", run)
        self.assertIn("--output gate-generated/port-variable-checkov.json", run)
        self.assertNotIn("0 if not failed else 1", run)
        self.assertNotIn('"returncode": 0 if', run)


if __name__ == "__main__":
    unittest.main()
