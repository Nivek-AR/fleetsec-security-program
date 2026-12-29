"""In-memory GitHub API fake and valid Security Scan run builder for publisher main() tests."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import zipfile
from datetime import timedelta
from urllib.parse import parse_qs, unquote, urlparse

import common

REPO = "Nivek-AR/fleetsec-security-program"
WATCHDOG_WORKFLOW_ID = 470627720
_UNSET = object()


def _zip_bytes(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


class FakeGitHubAPI:
    def __init__(self, policy: dict, repo: str = REPO):
        self.repo = repo
        self.policy = policy
        self.runs: dict[int, dict] = {}
        self.jobs: dict[int, list[dict]] = {}
        self.artifacts: dict[int, list[dict]] = {}
        self.artifact_zips: dict[int, bytes] = {}
        self.pulls: dict[int, dict] = {}
        self.pr_files: dict[int, list[dict]] = {}
        self.pr_reviews: dict[int, list[dict]] = {}
        self.statuses: list[dict] = []
        self.issues: dict[int, dict] = {}
        self.comments: dict[int, list[dict]] = {}
        self.labels: set[str] = set()
        self.branch_heads: dict[str, str] = {}
        self.files: dict[tuple[str, str], bytes | None] = {}
        self.fail_routes: list[tuple[str, str]] = []
        self.pr_get_head_override: dict[int, list[str]] = {}
        self.next_artifact_id = 1000
        self.next_status_id = 1
        self.next_issue_number = 100
        self.next_job_id = 500
        self.calls: list[tuple[str, str]] = []
        self.api_errors: list[str] = []
        self.watchdog_runs: list[dict] = []
        self.watchdog_runs_response: object = _UNSET
        self.watchdog_page_failures: dict[object, Exception | str] = {}
        self.watchdog_page_responses: dict[object, object] = {}
        self.watchdog_query_failures: dict[object, Exception | str] = {}
        self.watchdog_query_responses: dict[object, object] = {}
        self.watchdog_total_count_override: int | None = None
        self.watchdog_page_size: int | None = None
        # R5 simulation hooks: per-page/attempt callbacks, call/attempt inspection.
        self.watchdog_total_count_hook = None
        self.watchdog_before_runs_page = None
        self.watchdog_after_runs_page = None
        self.watchdog_page_transform = None
        self.watchdog_query_calls: list[dict] = []
        self.watchdog_query_attempts: dict[tuple, int] = {}
        self.workflow_lookup_id = WATCHDOG_WORKFLOW_ID
        self.workflow_lookup_path: str | None = None
        self.workflow_lookup_response: object = _UNSET
        self.workflow_lookup_failure = False
        self.run_response_overrides: dict[int, dict] = {}
        self.workflow_dispatches: list[dict] = []
        self.next_run_id = 9000
        self.dispatch_creates_run = True
        self.dispatch_run_status = "queued"
        self.dispatch_run_conclusion: str | None = None
        self.dispatch_run_id: int | None = None
        self.dispatch_fail_keys: set[str] = set()
        self.fail_then_pass: list[list] = []
        self.file_read_failures: dict[tuple[str, str], int] = {}

    def add_label(self, name: str) -> None:
        self.labels.add(name)

    def fail_times(self, method: str, path_contains: str, times: int = 1) -> None:
        self.fail_then_pass.append([method, path_contains, int(times)])

    def fail_file_reads(self, path: str, ref: str, times: int = 1) -> None:
        self.file_read_failures[(path, ref)] = int(times)

    def add_watchdog_run(
        self,
        pr_number: int,
        head_sha: str,
        watchdog_key: str,
        chunk: int,
        *,
        status: str = "completed",
        conclusion: str | None = "success",
        run_id: int | None = None,
        display_title: str | None = None,
        name: str = "Break-glass Watchdog",
        event: str = "workflow_dispatch",
        head_branch: str = "main",
        path: str = ".github/workflows/break-glass-watchdog.yml",
        workflow_id: int | None = None,
        created_at: str | None = None,
        updated_at: str | None = None,
    ) -> dict:
        if run_id is None:
            run_id = self.next_run_id
            self.next_run_id += 1
        if workflow_id is None:
            workflow_id = WATCHDOG_WORKFLOW_ID
        title = display_title if display_title is not None else (
            f"Break-glass watchdog pr={pr_number} sha={head_sha} key={watchdog_key} chunk={chunk}"
        )
        run = {
            "id": run_id,
            "name": name,
            "path": path,
            "event": event,
            "status": status,
            "conclusion": conclusion,
            "display_title": title,
            "head_branch": head_branch,
            "head_sha": head_sha,
            "workflow_id": workflow_id,
            "created_at": created_at or common.iso_now(),
            "updated_at": updated_at or common.iso_now(),
            "html_url": f"https://github.com/{REPO}/actions/runs/{run_id}",
            "repository": {"full_name": self.repo},
        }
        self.watchdog_runs.append(run)
        return run

    def add_pr(
        self,
        number: int,
        sha: str,
        *,
        head_branch: str = "feature/publisher-tests",
        head_repo: str | None = None,
        base_branch: str = "main",
        state: str = "open",
    ) -> dict:
        pr = {
            "number": number,
            "state": state,
            "user": {"login": "Nivek-AR", "id": 131178039},
            "base": {"ref": base_branch, "repo": {"full_name": self.repo}},
            "head": {
                "ref": head_branch,
                "sha": sha,
                "repo": {"full_name": head_repo or self.repo},
            },
        }
        self.pulls[number] = pr
        self.pr_files.setdefault(number, [{"filename": "src/FleetSec.Api.Secure/Program.cs"}])
        self.pr_reviews.setdefault(number, [])
        return pr

    def add_issue(self, number: int, title: str, body: str, labels: list[str], state: str = "open") -> dict:
        issue = {
            "number": number,
            "title": title,
            "body": body,
            "labels": [{"name": name} for name in labels],
            "state": state,
            "pull_request": False,
        }
        self.issues[number] = issue
        self.comments[number] = []
        for name in labels:
            self.labels.add(name)
        return copy.deepcopy(issue)

    def register_scan_run(
        self,
        run_id: int,
        sha: str,
        *,
        event: str = "pull_request",
        head_branch: str = "feature/publisher-tests",
        head_repo: str | None = None,
        medium_findings: list[dict] | None = None,
        high_findings: list[dict] | None = None,
        created_at: str | None = None,
        conclusion: str | None = None,
        include_artifacts: bool = True,
        status: str = "completed",
    ) -> dict:
        medium_findings = medium_findings or []
        high_findings = high_findings or []
        run = {
            "id": run_id,
            "name": "Security Scan",
            "path": ".github/workflows/security-scan.yml",
            "repository": {"full_name": self.repo},
            "head_repository": {"full_name": head_repo or self.repo},
            "event": event,
            "status": status,
            "conclusion": conclusion or ("failure" if high_findings else "success"),
            "head_sha": sha,
            "head_branch": head_branch,
            "html_url": f"https://github.com/{self.repo}/actions/runs/{run_id}",
            "created_at": created_at or f"2026-12-27T12:{run_id % 60:02d}:00Z",
        }
        self.runs[run_id] = run
        jobs: list[dict] = []
        artifacts: list[dict] = []
        sbom_raw = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "metadata": {"component": {"bom-ref": "root", "type": "application", "name": "."}},
                "components": [
                    {
                        "bom-ref": "pkg-ref",
                        "type": "library",
                        "name": "Pkg",
                        "version": "1.0.0",
                        "purl": "pkg:nuget/Pkg@1.0.0",
                    }
                ],
                "dependencies": [
                    {"ref": "root", "dependsOn": ["pkg-ref"]},
                    {"ref": "pkg-ref", "dependsOn": []},
                ],
            }
        ).encode("utf-8")
        for job_policy in self.policy["required_jobs"]:
            tool = job_policy["tool"]
            name = job_policy["name"]
            findings: list[dict] = []
            blocking: list[str] = []
            metadata: dict = {}
            job_conclusion = "success"
            if tool == "zap":
                coverage = {
                    "protected_total": 9,
                    "covered_total": 9,
                    "coverage_ratio": 1.0,
                    "required_ratio": 0.8,
                    "meets_threshold": True,
                    "operations": [],
                }
                metadata = {"coverage": coverage, "severity_mapping": {}}
                for item in medium_findings:
                    finding = common.make_finding(
                        scanner="zap",
                        rule=item.get("rule", "10038:Medium finding"),
                        severity="MEDIUM",
                        path=item.get("path", "GET /api/v1/drivers/1"),
                        message=item.get("message", "medium finding"),
                    )
                    finding["id"] = item.get("id", "zap:10038:GET:/api/v1/drivers/1")
                    findings.append(finding)
                for item in high_findings:
                    finding = common.make_finding(
                        scanner="zap",
                        rule=item.get("rule", "40018:High finding"),
                        severity="HIGH",
                        path=item.get("path", "GET /api/v1/vehicles"),
                        message=item.get("message", "high finding"),
                    )
                    finding["id"] = item.get("id", "zap:40018:GET:/api/v1/vehicles")
                    findings.append(finding)
                    blocking.append(finding["id"])
                if high_findings:
                    job_conclusion = "failure"
            elif tool in ("trivy-fs", "trivy-image"):
                metadata = {"tool_exit_code": 0, "tool_status": "ok_no_blocking"}
            elif tool == "image-pin":
                for item in high_findings:
                    finding = common.make_finding(
                        scanner="image-pin",
                        rule=item.get("rule", "unpinned-image-or-action"),
                        severity="HIGH",
                        path=item.get("path", "tmp-bg5/Dockerfile:1"),
                        line=int(item.get("line", 1)),
                        message=item.get("message", "unpinned image or action"),
                    )
                    if item.get("id"):
                        finding["id"] = str(item["id"])
                    findings.append(finding)
                    blocking.append(finding["id"])
                if high_findings:
                    job_conclusion = "failure"
            elif tool == "sbom":
                metadata = {
                    "components": 1,
                    "dependencies": 2,
                    "tool_exit_code": 0,
                    "tool_status": "ok_no_blocking",
                    "sbom_sha256": hashlib.sha256(sbom_raw).hexdigest(),
                }
            elif tool == "checkov":
                metadata = {
                    "real_terraform_coverage": "scanned:40",
                    "real_terraform": {"status": "clean", "roots": ["modules/security-baseline"], "resources": 40, "inline_skips": []},
                    "fixtures": [{"case": "safe.tf", "ok": True}],
                }
            elif tool == "terraform-gate":
                metadata = {
                    "status": "clean",
                    "resources_checked": 1,
                    "policy_source": "base-trusted",
                    "gate_policy_source": "base",
                    "policy_additions": {"wildcard_exceptions": [], "tolerated_unknowns": []},
                }
            elif tool == "expected-detection":
                metadata = {"cases": [{"ok": True}], "secret_value_printed": False}
            elif tool == "policy-evaluator":
                metadata = {"passed": True}
            elif tool == "python-static":
                metadata = {"files_checked": 1, "import_errors": 0, "ruff_findings": 0, "syntax_errors": 0}
            report = common.make_report(
                tool=tool,
                tool_version="fake",
                commit=sha,
                findings=findings,
                blocking=blocking,
                complete=True,
                errors=[],
                metadata=metadata,
            )
            artifact_name = job_policy["artifact"]
            artifact_id = self.next_artifact_id
            self.next_artifact_id += 1
            if include_artifacts:
                if tool == "sbom":
                    artifact_bytes = _zip_bytes({"report.json": json.dumps(report).encode("utf-8"), "sbom.cdx.json": sbom_raw})
                else:
                    artifact_bytes = _zip_bytes({"report.json": json.dumps(report).encode("utf-8")})
                self.artifact_zips[artifact_id] = artifact_bytes
                artifacts.append({"id": artifact_id, "name": artifact_name, "expired": False})
            self.next_job_id += 1
            jobs.append(
                {
                    "id": self.next_job_id,
                    "name": name,
                    "run_id": run_id,
                    "status": "completed",
                    "conclusion": job_conclusion,
                }
            )
        if include_artifacts:
            sbom_artifact_id = self.next_artifact_id
            self.next_artifact_id += 1
            self.artifact_zips[sbom_artifact_id] = _zip_bytes({"sbom.cdx.json": sbom_raw})
            artifacts.append({"id": sbom_artifact_id, "name": "sbom", "expired": False})
        self.jobs[run_id] = jobs
        self.artifacts[run_id] = artifacts
        return run

    def fail(self, method: str, path_contains: str) -> None:
        self.fail_routes.append((method, path_contains))

    @staticmethod
    def _parse_iso_or_none(value: object):
        try:
            return common.parse_iso(str(value))
        except Exception:  # noqa: BLE001
            return None

    def _matches_created_filter(self, run: dict, expression: str) -> bool:
        created = self._parse_iso_or_none(run.get("created_at"))
        if created is None:
            # Damaged records must still be surfaced so validation fails closed.
            return True
        text = str(expression)
        try:
            if text.startswith(">="):
                return created >= common.parse_iso(text[2:])
            if text.startswith("<="):
                return created <= common.parse_iso(text[2:])
            if text.startswith(">"):
                return created > common.parse_iso(text[1:])
            if text.startswith("<"):
                return created < common.parse_iso(text[1:])
            if ".." in text:
                start, end = text.split("..", 1)
                return common.parse_iso(start) <= created <= common.parse_iso(end)
            return created == common.parse_iso(text)
        except Exception:  # noqa: BLE001
            return True

    @staticmethod
    def _watchdog_query_text_matches(key: str, path: str, raw_query: str, decoded: str) -> bool:
        return key in path or key in raw_query or key in decoded

    def _watchdog_key_matches(self, key: object, context: dict) -> bool:
        """Match a legacy page int, query substring, tuple of matchers, or callable."""
        if isinstance(key, bool):
            return False
        if isinstance(key, int):
            return key == context["page"]
        if isinstance(key, str):
            return self._watchdog_query_text_matches(
                key, context["path"], context["raw_query"], context["decoded_query"]
            )
        if isinstance(key, tuple):
            return all(self._watchdog_part_matches(part, context) for part in key)
        if callable(key):
            return bool(key(context))
        return False

    def _watchdog_part_matches(self, part: object, context: dict) -> bool:
        if isinstance(part, bool):
            return False
        if isinstance(part, int):
            return part == context["page"]
        if isinstance(part, str):
            return self._watchdog_query_text_matches(
                part, context["path"], context["raw_query"], context["decoded_query"]
            )
        if callable(part):
            return bool(part(context))
        return False

    @staticmethod
    def _watchdog_response(value: object, context: dict) -> object:
        if callable(value):
            value = value(context)
        return copy.deepcopy(value) if isinstance(value, (dict, list)) else value

    def _workflow_runs_page(self, path: str, raw_query: str, q: dict) -> dict:
        page = int((q.get("page") or ["1"])[0])
        per_page = int((q.get("per_page") or ["100"])[0])
        if self.watchdog_page_size is not None:
            per_page = int(self.watchdog_page_size)
        decoded_query = unquote(raw_query)
        filters = {
            str(key): values[0]
            for key, values in q.items()
            if key not in ("page", "per_page") and values
        }
        filter_key = tuple(sorted((str(key), tuple(values)) for key, values in q.items() if key not in ("page", "per_page")))
        if page == 1:
            self.watchdog_query_attempts[filter_key] = self.watchdog_query_attempts.get(filter_key, 0) + 1
        attempt = max(1, self.watchdog_query_attempts.get(filter_key, 0))
        context = {
            "api": self,
            "path": path,
            "raw_query": raw_query,
            "decoded_query": decoded_query,
            "q": q,
            "filters": filters,
            "filter_key": filter_key,
            "page": page,
            "per_page": per_page,
            "attempt": attempt,
        }
        self.watchdog_query_calls.append(context)
        for key, failure in self.watchdog_query_failures.items():
            if self._watchdog_key_matches(key, context):
                if isinstance(failure, BaseException):
                    raise failure
                raise common.PipelineError(str(failure))
        for key, failure in self.watchdog_page_failures.items():
            if self._watchdog_key_matches(key, context):
                if isinstance(failure, BaseException):
                    raise failure
                raise common.PipelineError(str(failure))
        for key, response in self.watchdog_page_responses.items():
            if self._watchdog_key_matches(key, context):
                return self._watchdog_response(response, context)
        if self.watchdog_runs_response is not _UNSET and page == 1:
            return self._watchdog_response(self.watchdog_runs_response, context)
        for key, response in self.watchdog_query_responses.items():
            if self._watchdog_key_matches(key, context):
                return self._watchdog_response(response, context)
        if callable(self.watchdog_before_runs_page):
            self.watchdog_before_runs_page(context)
        event = (q.get("event") or [None])[0]
        status = (q.get("status") or [None])[0]
        created_filter = (q.get("created") or [None])[0]
        filtered: list = []
        for run in self.watchdog_runs:
            if not isinstance(run, dict):
                filtered.append(run)
                continue
            if event and run.get("event") and str(run.get("event")) != event:
                continue
            if status and run.get("status") and str(run.get("status")) != status:
                continue
            if created_filter and not self._matches_created_filter(run, created_filter):
                continue
            filtered.append(run)
        total_count = len(filtered)
        if callable(self.watchdog_total_count_hook):
            override = self.watchdog_total_count_hook(context)
            if override is not None:
                total_count = int(override)
        if self.watchdog_total_count_override is not None:
            total_count = int(self.watchdog_total_count_override)
        start = max(0, (page - 1) * per_page)
        batch = filtered[start : start + per_page]
        if callable(self.watchdog_page_transform):
            transformed = self.watchdog_page_transform(context, copy.deepcopy(batch))
            if isinstance(transformed, list):
                batch = transformed
            else:
                batch = list(transformed)
        context["total_count"] = total_count
        context["returned_ids"] = [
            int(run["id"])
            for run in batch
            if isinstance(run, dict) and isinstance(run.get("id"), int) and not isinstance(run.get("id"), bool)
        ]
        response = {
            "total_count": total_count,
            "workflow_runs": [copy.deepcopy(run) for run in batch],
        }
        if callable(self.watchdog_after_runs_page):
            self.watchdog_after_runs_page(context)
        return response

    def _maybe_fail(self, method: str, path: str) -> None:
        parsed_path = urlparse(path).path
        for fail_method, fail_path in self.fail_routes:
            if (not fail_method or fail_method == method) and (fail_path in path or fail_path in parsed_path):
                raise common.PipelineError(f"simulated API failure: {method} {fail_path}")
        for entry in self.fail_then_pass:
            fail_method, fail_path, remaining = entry
            if remaining <= 0:
                continue
            if (not fail_method or fail_method == method) and (fail_path in path or fail_path in parsed_path):
                entry[2] -= 1
                raise common.PipelineError(f"simulated transient API failure: {method} {fail_path}")

    def _issue_list(self, label: str | None) -> list[dict]:
        items = []
        for issue in sorted(self.issues.values(), key=lambda x: int(x["number"])):
            names = [str(x.get("name")) for x in issue.get("labels", []) if isinstance(x, dict)]
            if label and label not in names:
                continue
            if issue.get("pull_request"):
                continue
            items.append(copy.deepcopy(issue))
        return items

    def request(self, method: str, path: str, payload=None, expected=(200,)):
        self.calls.append((method, path))
        self._maybe_fail(method, path)
        parsed = urlparse(path)
        p = parsed.path
        q = parse_qs(parsed.query)
        if method == "GET":
            if p == f"/repos/{self.repo}/actions/runs/{p.rsplit('/', 1)[-1]}":
                run_id = int(p.rsplit("/", 1)[-1])
                if run_id in self.run_response_overrides:
                    return copy.deepcopy(self.run_response_overrides[run_id])
                if run_id in self.runs:
                    return copy.deepcopy(self.runs[run_id])
                for run in self.watchdog_runs:
                    if int(run.get("id") or 0) == run_id:
                        return copy.deepcopy(run)
                raise common.PipelineError("run missing")
            if p.endswith("/jobs"):
                run_id = int(p.split("/actions/runs/", 1)[1].split("/", 1)[0])
                page = int((q.get("page") or ["1"])[0])
                return {"jobs": copy.deepcopy(self.jobs.get(run_id, [])) if page == 1 else []}
            if p.endswith("/artifacts"):
                run_id = int(p.split("/actions/runs/", 1)[1].split("/", 1)[0])
                page = int((q.get("page") or ["1"])[0])
                return {"artifacts": copy.deepcopy(self.artifacts.get(run_id, [])) if page == 1 else []}
            if p == f"/repos/{self.repo}/actions/runs":
                event = (q.get("event") or [None])[0]
                branch = (q.get("branch") or [None])[0]
                runs = []
                for run in sorted(self.runs.values(), key=lambda x: (str(x.get("created_at")), int(x.get("id") or 0)), reverse=True):
                    if event and run.get("event") != event:
                        continue
                    if branch and run.get("head_branch") != branch:
                        continue
                    runs.append(copy.deepcopy(run))
                return {"workflow_runs": runs}
            workflow_prefix = f"/repos/{self.repo}/actions/workflows/"
            if p.startswith(workflow_prefix) and "/" not in p[len(workflow_prefix):]:
                if self.workflow_lookup_failure:
                    raise common.PipelineError("simulated workflow lookup failure")
                if self.workflow_lookup_response is not _UNSET:
                    response = self.workflow_lookup_response
                    return copy.deepcopy(response) if isinstance(response, (dict, list)) else response
                workflow_file = unquote(p[len(workflow_prefix):])
                return {
                    "id": self.workflow_lookup_id,
                    "path": self.workflow_lookup_path or f".github/workflows/{workflow_file}",
                    "name": "Break-glass Watchdog",
                    "state": "active",
                }
            if p.startswith(workflow_prefix) and p.endswith("/runs"):
                return self._workflow_runs_page(path, parsed.query, q)
            if p.startswith(f"/repos/{self.repo}/branches/"):
                branch = unquote(p.rsplit("/", 1)[-1])
                if branch not in self.branch_heads:
                    raise common.PipelineError("branch missing")
                return {"commit": {"sha": self.branch_heads[branch]}}
            if p.startswith(f"/repos/{self.repo}/pulls/") and p.count("/") == 5:
                number = int(p.rsplit("/", 1)[-1])
                pr = self.pulls.get(number)
                if not pr:
                    raise common.PipelineError("pull request missing")
                result = copy.deepcopy(pr)
                overrides = self.pr_get_head_override.get(number)
                if overrides:
                    result["head"]["sha"] = overrides.pop(0)
                return result
            if p == f"/repos/{self.repo}/issues":
                label = (q.get("labels") or [None])[0]
                if label:
                    label = unquote(label)
                page = int((q.get("page") or ["1"])[0])
                return self._issue_list(label) if page == 1 else []
            if p.startswith(f"/repos/{self.repo}/issues/"):
                number = int(p.rsplit("/", 1)[-1])
                if number not in self.issues:
                    raise common.PipelineError("issue missing")
                return copy.deepcopy(self.issues[number])
            if p.startswith(f"/repos/{self.repo}/labels/"):
                label = unquote(p.rsplit("/", 1)[-1])
                if label in self.labels:
                    return {"name": label}
                raise common.PipelineError("label missing")
            if p.startswith(f"/repos/{self.repo}/commits/") and p.endswith("/statuses"):
                sha = p.split("/commits/", 1)[1].split("/statuses", 1)[0]
                return [copy.deepcopy(x) for x in self.statuses if x.get("sha") == sha and x.get("context") == "security-policy"]
            if p.startswith("/users/"):
                login = unquote(p.rsplit("/", 1)[-1])
                for approver in self.policy["break_glass"]["approvers"]:
                    if approver["login"] == login:
                        return {"login": login, "id": approver["id"]}
                return {"login": login, "id": 0}
            if "/collaborators/" in p and p.endswith("/permission"):
                return {"permission": "write", "role_name": "write"}
        if method == "POST":
            if p.startswith(f"/repos/{self.repo}/actions/workflows/") and p.endswith("/dispatches"):
                inputs = (payload or {}).get("inputs") or {}
                key = str(inputs.get("watchdog_key") or "")
                chunk = str(inputs.get("chunk") or "")
                if key in self.dispatch_fail_keys:
                    raise common.PipelineError("simulated dispatch API failure HTTP 500")
                self.workflow_dispatches.append(copy.deepcopy(payload))
                if self.dispatch_creates_run:
                    self.add_watchdog_run(
                        int(inputs.get("pr_number") or 0),
                        str(inputs.get("head_sha") or ""),
                        key,
                        int(chunk or "1"),
                        status=self.dispatch_run_status,
                        conclusion=self.dispatch_run_conclusion,
                        run_id=self.dispatch_run_id,
                    )
                return None
            if p.startswith(f"/repos/{self.repo}/statuses/"):
                sha = p.rsplit("/", 1)[-1]
                status = {
                    "id": self.next_status_id,
                    "sha": sha,
                    "state": payload["state"],
                    "context": payload["context"],
                    "description": payload["description"],
                    "target_url": payload["target_url"],
                    "created_at": common.iso_now(),
                }
                self.next_status_id += 1
                self.statuses.append(status)
                return status
            if p == f"/repos/{self.repo}/labels":
                self.labels.add(payload["name"])
                return payload
            if p == f"/repos/{self.repo}/issues":
                number = self.next_issue_number
                self.next_issue_number += 1
                issue = self.add_issue(number, payload["title"], payload["body"], payload.get("labels", []))
                return issue
            if p.startswith(f"/repos/{self.repo}/issues/") and p.endswith("/comments"):
                number = int(p.split("/issues/", 1)[1].split("/", 1)[0])
                comment = {"id": len(self.comments.setdefault(number, [])) + 1, "body": payload["body"]}
                self.comments[number].append(comment)
                return comment
        if method == "PATCH" and p.startswith(f"/repos/{self.repo}/issues/"):
            number = int(p.rsplit("/", 1)[-1])
            issue = self.issues.get(number)
            if not issue:
                raise common.PipelineError("issue missing")
            issue.update(payload)
            return copy.deepcopy(issue)
        raise AssertionError(f"unexpected request {method} {path}")

    def paginate(self, path: str, max_pages: int = 20):
        self.calls.append(("PAGINATE", path))
        self._maybe_fail("GET", path)
        parsed = urlparse(path)
        p = parsed.path
        q = parse_qs(parsed.query)
        if p == f"/repos/{self.repo}/pulls" and (q.get("state") or [""])[0] == "open":
            base = (q.get("base") or ["main"])[0]
            return [
                copy.deepcopy(pr)
                for pr in sorted(self.pulls.values(), key=lambda x: int(x["number"]))
                if pr.get("state") == "open" and (pr.get("base") or {}).get("ref") == base
            ]
        if p.startswith(f"/repos/{self.repo}/pulls/") and p.endswith("/files"):
            number = int(p.split("/pulls/", 1)[1].split("/", 1)[0])
            return copy.deepcopy(self.pr_files.get(number, []))
        if p.startswith(f"/repos/{self.repo}/pulls/") and p.endswith("/reviews"):
            number = int(p.split("/pulls/", 1)[1].split("/", 1)[0])
            return copy.deepcopy(self.pr_reviews.get(number, []))
        if p.startswith(f"/repos/{self.repo}/commits/") and p.endswith("/statuses"):
            sha = p.split("/commits/", 1)[1].split("/statuses", 1)[0]
            return [copy.deepcopy(x) for x in self.statuses if x.get("sha") == sha and x.get("context") == "security-policy"]
        if p == f"/repos/{self.repo}/issues":
            label = (q.get("labels") or [None])[0]
            if label:
                label = unquote(label)
            return self._issue_list(label)
        raise AssertionError(f"unexpected paginate {path}")

    def paginate_strict(self, path: str, max_pages: int):
        self.calls.append(("PAGINATE_STRICT", path))
        results = self.paginate(path, max_pages=max_pages)
        limit = max(1, int(max_pages)) * 100
        if len(results) > limit:
            raise common.PipelineError(f"GitHub paginated response exceeded {max_pages} pages")
        return results

    def download_artifact_zip(self, artifact_id: int) -> bytes:
        self.calls.append(("DOWNLOAD", str(artifact_id)))
        self._maybe_fail("GET", f"/artifacts/{artifact_id}/zip")
        data = self.artifact_zips.get(artifact_id)
        if data is None:
            raise common.PipelineError("artifact missing")
        return data

    def get_file_bytes(self, path: str, ref: str, max_bytes: int = 1024 * 1024) -> bytes | None:
        remaining = self.file_read_failures.get((path, ref), 0)
        if remaining > 0:
            self.file_read_failures[(path, ref)] = remaining - 1
            raise common.PipelineError("simulated file read failure")
        return self.files.get((path, ref))


class FakeClock:
    def __init__(self, start=None):
        self.now = start or common.utcnow()
        self.sleeps: list[float] = []

    def now_fn(self):
        return self.now

    def sleep_fn(self, seconds):
        self.sleeps.append(seconds)
        self.now = self.now + timedelta(seconds=float(seconds))


def install_queued_to_in_progress_omission(api: FakeGitHubAPI, old_run: dict) -> dict:
    """Reproduce the exact active-state transition omission sequence on every inventory.

    The old active run starts ``queued`` outside the created window. The
    ``in_progress`` status query returns without it; immediately afterwards the
    run becomes ``in_progress`` so the ``queued`` status query also returns
    without it. After the ``queued`` response the run is reset to ``queued`` so
    the next inventory read in the same test reproduces the same race while the
    run remains active and omitted.
    """
    state = {
        "status_query_order": [],
        "in_progress_observed_status": [],
        "queued_observed_status": [],
    }

    def after_page(context: dict) -> None:
        filters = context["filters"]
        status = filters.get("status")
        if status is None:
            return
        state["status_query_order"].append(status)
        if status == "in_progress":
            state["in_progress_observed_status"].append(old_run.get("status"))
            if old_run.get("status") == "queued":
                old_run["status"] = "in_progress"
                old_run["conclusion"] = None
        elif status == "queued":
            state["queued_observed_status"].append(old_run.get("status"))
            if old_run.get("status") == "in_progress":
                old_run["status"] = "queued"
                old_run["conclusion"] = None

    api.watchdog_after_runs_page = after_page
    return state
