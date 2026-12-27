#!/usr/bin/env python3
"""Workflow condition and least-privilege checks for the break-glass pipeline."""

from __future__ import annotations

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


if __name__ == "__main__":
    unittest.main()
