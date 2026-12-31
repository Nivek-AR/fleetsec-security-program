#!/usr/bin/env python3
"""Unit tests for FleetSec security pipeline parsers, thresholds and policies."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SECURITY_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SECURITY_DIR.parents[1]
sys.path.insert(0, str(SECURITY_DIR))

import common  # noqa: E402
import dast_stage  # noqa: E402
import evaluate_core  # noqa: E402
import parse_trivy_image as trivy_image  # noqa: E402
import parse_trivy_fs as trivy_fs  # noqa: E402
import run_gitleaks  # noqa: E402
import run_semgrep  # noqa: E402
import terraform_gate  # noqa: E402
import check_image_pins  # noqa: E402
import run_checkov  # noqa: E402
import validate_sbom  # noqa: E402


class PipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = common.load_policy(SECURITY_DIR)

    def trivy_fs_report(self, vulns: list[dict], packages: list[dict]) -> dict:
        raw = {
            "Trivy": {"Version": "0.77.0"},
            "ArtifactName": ".",
            "Results": [
                {
                    "Target": "src/packages.lock.json",
                    "Class": "lang-pkgs",
                    "Type": "nuget",
                    "Packages": packages,
                    "Vulnerabilities": vulns,
                }
            ],
        }
        return trivy_fs.evaluate(raw, self.policy, "a" * 40)

    def base_packages(self) -> list[dict]:
        return [
            {"ID": "Direct.Pkg@1.0.0", "Name": "Direct.Pkg", "Version": "1.0.0", "Relationship": "direct"},
            {"ID": "Indirect.Pkg@1.0.0", "Name": "Indirect.Pkg", "Version": "1.0.0", "Relationship": "indirect"},
            {"ID": "Root.Pkg@1.0.0", "Name": "Root.Pkg", "Version": "1.0.0", "Relationship": "root"},
        ]

    def vuln(self, pkg: str, score: float | None, source: str = "nvd") -> dict:
        data = {
            "VulnerabilityID": f"CVE-2026-{pkg[:3]}",
            "PkgID": f"{pkg}@1.0.0",
            "PkgName": pkg,
            "InstalledVersion": "1.0.0",
            "Severity": "HIGH",
            "CVSS": {},
        }
        if score is not None:
            data["CVSS"][source] = {"V3Score": score, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
        return data

    def test_trivy_fs_direct_threshold_boundary(self) -> None:
        below = self.trivy_fs_report([self.vuln("Direct.Pkg", 7.9)], self.base_packages())
        self.assertEqual(below["blocking"], [])
        at = self.trivy_fs_report([self.vuln("Direct.Pkg", 8.0)], self.base_packages())
        self.assertEqual(len(at["blocking"]), 1)

    def test_trivy_fs_indirect_threshold_boundary(self) -> None:
        below = self.trivy_fs_report([self.vuln("Indirect.Pkg", 8.9)], self.base_packages())
        self.assertEqual(below["blocking"], [])
        at = self.trivy_fs_report([self.vuln("Indirect.Pkg", 9.0)], self.base_packages())
        self.assertEqual(len(at["blocking"]), 1)

    def test_trivy_fs_unknown_relationship_blocks(self) -> None:
        packages = self.base_packages()
        vuln = self.vuln("Ghost.Pkg", 1.0)
        report = self.trivy_fs_report([vuln], packages)
        self.assertEqual(len(report["blocking"]), 1)
        self.assertIn("relationship_unknown", report["findings"][0]["metadata"]["reasons"])

    def test_trivy_fs_missing_cvss_v3_blocks(self) -> None:
        report = self.trivy_fs_report([self.vuln("Direct.Pkg", None)], self.base_packages())
        self.assertEqual(len(report["blocking"]), 1)
        self.assertIn("missing_cvss_v3", report["findings"][0]["metadata"]["reasons"])

    def test_trivy_fs_uses_highest_cvss_v3_across_sources(self) -> None:
        vuln = self.vuln("Direct.Pkg", 7.0, "nvd")
        vuln["CVSS"]["ghsa"] = {"V3Score": 8.1}
        report = self.trivy_fs_report([vuln], self.base_packages())
        self.assertEqual(len(report["blocking"]), 1)
        self.assertEqual(report["findings"][0]["metadata"]["cvss_v3"], 8.1)

    def test_trivy_fs_falls_back_to_v3_vector_when_score_absent(self) -> None:
        vuln = self.vuln("Direct.Pkg", None)
        vuln["CVSS"]["nvd"] = {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
        report = self.trivy_fs_report([vuln], self.base_packages())
        self.assertIsNotNone(report["findings"][0]["metadata"]["cvss_v3"])
        self.assertEqual(len(report["blocking"]), 1)

    def test_cvss_first_roundup_and_vectors_without_numeric_score(self) -> None:
        self.assertEqual(common.parse_cvss_v3_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H"), 8.0)
        self.assertEqual(common.parse_cvss_v3_vector("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:L"), 9.0)
        self.assertEqual(common.parse_cvss_v3_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(common.parse_cvss_v3_vector("CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H"), 7.9)

        direct = self.vuln("Direct.Pkg", None)
        direct["CVSS"] = {"nvd": {"V3Score": None, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H"}}
        report_direct = self.trivy_fs_report([direct], self.base_packages())
        self.assertEqual(report_direct["findings"][0]["metadata"]["cvss_v3"], 8.0)
        self.assertEqual(len(report_direct["blocking"]), 1)

        indirect = self.vuln("Indirect.Pkg", None)
        indirect["CVSS"] = {"nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:L"}}
        report_indirect = self.trivy_fs_report([indirect], self.base_packages())
        self.assertEqual(report_indirect["findings"][0]["metadata"]["cvss_v3"], 9.0)
        self.assertEqual(len(report_indirect["blocking"]), 1)

    def test_cvss_malformed_missing_and_unsupported_versions_fail_closed(self) -> None:
        for vector in [
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H",  # missing A
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/C:H/I:H/A:H",  # missing S
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H/AV:N",  # duplicate
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H/X:Y",  # unknown metric
            "CVSS:3.1/AV:X/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H",  # invalid value
            "CVSS:2.0/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H",  # unsupported version
            "CVSS:4.0/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H",  # unsupported version
            "not-a-vector",
        ]:
            self.assertIsNone(common.parse_cvss_v3_vector(vector), vector)

    def test_poc_vectors_scores_unchanged(self) -> None:
        data = json.loads((REPO_ROOT / "poc/vectors.json").read_text(encoding="utf-8"))
        self.assertEqual(len(data["findings"]), 13)
        for finding in data["findings"]:
            self.assertEqual(common.parse_cvss_v3_vector(finding["vector"]), float(finding["score"]), finding["id"])

    def test_trivy_fs_requires_relationship_evidence(self) -> None:
        report = self.trivy_fs_report([], [])
        self.assertFalse(report["complete"])

    def test_trivy_image_blocks_critical(self) -> None:
        raw = {
            "Trivy": {"Version": "0.77.0"},
            "Results": [
                {
                    "Target": "image",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-1", "Severity": "CRITICAL", "PkgName": "p", "InstalledVersion": "1"},
                        {"VulnerabilityID": "CVE-2", "Severity": "HIGH", "PkgName": "q", "InstalledVersion": "1"},
                    ],
                }
            ],
        }
        report = trivy_image.evaluate(raw, self.policy, "b" * 40)
        self.assertEqual(len(report["blocking"]), 1)

    def test_trivy_image_cve_across_packages_yields_distinct_valid_ids(self) -> None:
        commit = "e" * 40
        target = "sha256:" + "a" * 64 + " (ubuntu 24.04)"
        vulns = [
            {
                "VulnerabilityID": "CVE-2026-1234",
                "Severity": "CRITICAL",
                "PkgName": "gcc-14-base",
                "InstalledVersion": "14.2.0-4ubuntu2",
            },
            {
                "VulnerabilityID": "CVE-2026-1234",
                "Severity": "CRITICAL",
                "PkgName": "libgcc-s1",
                "InstalledVersion": "14.2.0-4ubuntu2",
            },
            {
                "VulnerabilityID": "CVE-2026-1234",
                "Severity": "CRITICAL",
                "PkgName": "libstdc++6",
                "InstalledVersion": "14.2.0-4ubuntu2",
            },
            {
                "VulnerabilityID": "CVE-2026-1234",
                "Severity": "CRITICAL",
                "PkgName": "app-pkg",
                "InstalledVersion": "1.2.3",
                "PkgPath": "app/lib/app.cs",
            },
        ]
        raw = {
            "Trivy": {"Version": "0.77.0"},
            "Results": [{"Target": target, "Vulnerabilities": vulns}],
        }
        report = trivy_image.evaluate(raw, self.policy, commit)
        self.assertEqual(len(report["findings"]), 4)
        ids = [finding["id"] for finding in report["findings"]]
        self.assertEqual(len(set(ids)), 4)
        for vuln, finding in zip(vulns, report["findings"]):
            self.assertIn(vuln["PkgName"], finding["id"])
            self.assertIn(vuln["InstalledVersion"], finding["id"])
            if vuln.get("PkgPath"):
                self.assertIn(vuln["PkgPath"], finding["id"])
        job_policy = next(job for job in self.policy["required_jobs"] if job["tool"] == "trivy-image")
        evaluate_core.validate_trusted_report(
            job_policy, report, commit, self.policy, security_dir=SECURITY_DIR
        )

    def test_trivy_fs_same_cve_for_two_packages_yields_distinct_valid_ids(self) -> None:
        first = self.vuln("Direct.Pkg", 7.0)
        second = self.vuln("Indirect.Pkg", 7.0)
        second["VulnerabilityID"] = first["VulnerabilityID"]
        report = self.trivy_fs_report([first, second], self.base_packages())
        ids = [finding["id"] for finding in report["findings"]]
        self.assertEqual(len(ids), 2)
        self.assertEqual(len(set(ids)), 2)
        for finding, vuln in zip(report["findings"], [first, second]):
            self.assertIn(vuln["PkgName"], finding["id"])
            self.assertIn(vuln["InstalledVersion"], finding["id"])
        job_policy = next(job for job in self.policy["required_jobs"] if job["tool"] == "trivy-fs")
        evaluate_core.validate_trusted_report(
            job_policy, report, "a" * 40, self.policy, security_dir=SECURITY_DIR
        )

    def test_over_length_trivy_image_ids_remain_distinct(self) -> None:
        target = "sha256:" + "b" * 64 + " (ubuntu 24.04)"
        long_package = "package-" + "a" * 200
        vulns = [
            {
                "VulnerabilityID": "CVE-2026-9999",
                "Severity": "HIGH",
                "PkgName": long_package,
                "InstalledVersion": "1.0.0",
            },
            {
                "VulnerabilityID": "CVE-2026-9999",
                "Severity": "HIGH",
                "PkgName": long_package,
                "InstalledVersion": "2.0.0",
            },
        ]
        raw = {
            "Trivy": {"Version": "0.77.0"},
            "Results": [{"Target": target, "Vulnerabilities": vulns}],
        }
        report = trivy_image.evaluate(raw, self.policy, "f" * 40)
        ids = [finding["id"] for finding in report["findings"]]
        self.assertEqual(len(ids), 2)
        self.assertEqual(len(set(ids)), 2)
        for finding_id in ids:
            self.assertEqual(len(finding_id), common.MAX_FINDING_ID_LEN)
        prefix_len = common.MAX_FINDING_ID_LEN - 17
        self.assertEqual(ids[0][:prefix_len], ids[1][:prefix_len])

    def test_semgrep_finding_for_result_discriminates_start_line(self) -> None:
        def result(line: int) -> dict:
            return {
                "check_id": "fleetsec-csharp-sql-concat",
                "path": "src/FleetSec.Api/Program.cs",
                "extra": {"severity": "ERROR", "message": "SQL concatenation"},
                "start": {"line": line},
            }

        first = run_semgrep.finding_for_result(result(10), "full")
        second = run_semgrep.finding_for_result(result(42), "full")
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(first["line"], 10)
        self.assertEqual(second["line"], 42)
        self.assertTrue(first["id"].startswith("semgrep:"))
        self.assertTrue(first["id"].endswith(":10"))
        self.assertTrue(second["id"].endswith(":42"))
        self.assertEqual(first["severity"], "HIGH")

    def test_semgrep_finding_for_result_discriminates_start_column(self) -> None:
        def result(col: int | None) -> dict:
            start = {"line": 10}
            if col is not None:
                start["col"] = col
            return {
                "check_id": "fleetsec-csharp-sql-concat",
                "path": "src/FleetSec.Api/Program.cs",
                "extra": {"severity": "ERROR", "message": "SQL concatenation"},
                "start": start,
            }

        first = run_semgrep.finding_for_result(result(3), "full")
        second = run_semgrep.finding_for_result(result(27), "full")
        self.assertNotEqual(first["id"], second["id"])
        self.assertTrue(first["id"].endswith(":10:3"))
        self.assertTrue(second["id"].endswith(":10:27"))
        line_only = run_semgrep.finding_for_result(result(None), "full")
        self.assertTrue(line_only["id"].endswith(":10"))

    def test_semgrep_sanitization_collisions_yield_distinct_stable_ids(self) -> None:
        def result(path: str) -> dict:
            return {
                "check_id": "fleetsec-csharp-sql-concat",
                "path": path,
                "extra": {"severity": "ERROR", "message": "SQL concatenation"},
                "start": {"line": 10, "col": 3},
            }

        spaced = run_semgrep.finding_for_result(result("src/my file.cs"), "full")
        hyphenated = run_semgrep.finding_for_result(result("src/my-file.cs"), "full")
        self.assertNotEqual(spaced["id"], hyphenated["id"])
        self.assertEqual(spaced["id"], run_semgrep.finding_for_result(result("src/my file.cs"), "full")["id"])
        self.assertEqual(hyphenated["id"], run_semgrep.finding_for_result(result("src/my-file.cs"), "full")["id"])

    def test_gitleaks_finding_for_item_discriminates_start_line(self) -> None:
        def item(line: int) -> dict:
            return {
                "RuleID": "generic-api-key",
                "File": "src/FleetSec.Api/appsettings.json",
                "StartLine": line,
            }

        first = run_gitleaks.finding_for_item(item(3), REPO_ROOT)
        second = run_gitleaks.finding_for_item(item(9), REPO_ROOT)
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(first["line"], 3)
        self.assertEqual(second["line"], 9)
        self.assertTrue(first["id"].endswith(":3"))
        self.assertTrue(second["id"].endswith(":9"))

    def test_gitleaks_finding_for_item_discriminates_start_column(self) -> None:
        def item(column: int | None) -> dict:
            data = {
                "RuleID": "generic-api-key",
                "File": "src/FleetSec.Api/appsettings.json",
                "StartLine": 7,
            }
            if column is not None:
                data["StartColumn"] = column
            return data

        first = run_gitleaks.finding_for_item(item(5), REPO_ROOT)
        second = run_gitleaks.finding_for_item(item(21), REPO_ROOT)
        self.assertNotEqual(first["id"], second["id"])
        self.assertTrue(first["id"].endswith(":7:5"))
        self.assertTrue(second["id"].endswith(":7:21"))
        line_only = run_gitleaks.finding_for_item(item(None), REPO_ROOT)
        self.assertTrue(line_only["id"].endswith(":7"))

    def test_trivy_image_target_sanitization_collisions_yield_distinct_valid_ids(self) -> None:
        commit = "1" * 40
        vuln = {
            "VulnerabilityID": "CVE-2026-7777",
            "Severity": "HIGH",
            "PkgName": "pkg",
            "InstalledVersion": "1.0.0",
        }
        raw = {
            "Trivy": {"Version": "0.77.0"},
            "Results": [
                {"Target": "dir/my lib", "Vulnerabilities": [dict(vuln)]},
                {"Target": "dir/my-lib", "Vulnerabilities": [dict(vuln)]},
            ],
        }
        report = trivy_image.evaluate(raw, self.policy, commit)
        ids = [finding["id"] for finding in report["findings"]]
        self.assertEqual(len(ids), 2)
        self.assertNotEqual(ids[0], ids[1])
        job_policy = next(job for job in self.policy["required_jobs"] if job["tool"] == "trivy-image")
        evaluate_core.validate_trusted_report(
            job_policy, report, commit, self.policy, security_dir=SECURITY_DIR
        )

    def test_lossless_finding_id_keeps_exact_format_without_digest(self) -> None:
        finding = common.make_finding(
            scanner="checkov",
            rule="CKV_AWS_24:aws_security_group.x",
            severity="HIGH",
            path="main.tf",
            message="CKV_AWS_24 failed for aws_security_group.x",
        )
        self.assertEqual(finding["id"], "checkov:CKV_AWS_24:aws_security_group.x:main.tf")

    def test_trivy_image_discriminator_separates_ambiguous_package_tuples(self) -> None:
        commit = "c" * 40
        target = "sha256:" + "c" * 64 + " (ubuntu 24.04)"
        colon_split = [
            {
                "VulnerabilityID": "CVE-2026-4242",
                "Severity": "HIGH",
                "PkgName": "pkg",
                "InstalledVersion": "1:2",
            },
            {
                "VulnerabilityID": "CVE-2026-4242",
                "Severity": "HIGH",
                "PkgName": "pkg",
                "InstalledVersion": "1",
                "PkgPath": "2",
            },
        ]
        path_variants = [
            {
                "VulnerabilityID": "CVE-2026-4242",
                "Severity": "HIGH",
                "PkgName": "pkg",
                "InstalledVersion": "3",
                "PkgPath": "dir/my lib",
            },
            {
                "VulnerabilityID": "CVE-2026-4242",
                "Severity": "HIGH",
                "PkgName": "pkg",
                "InstalledVersion": "3",
                "PkgPath": "dir/my-lib",
            },
        ]
        raw = {
            "Trivy": {"Version": "0.77.0"},
            "Results": [{"Target": target, "Vulnerabilities": colon_split + path_variants}],
        }
        report = trivy_image.evaluate(raw, self.policy, commit)
        ids = [finding["id"] for finding in report["findings"]]
        self.assertEqual(len(ids), 4)
        self.assertEqual(len(set(ids)), 4)
        self.assertNotEqual(ids[0], ids[1])
        self.assertNotEqual(ids[2], ids[3])
        for finding_id in ids[0:2]:
            self.assertIn("pkg:1:2", finding_id)
        job_policy = next(job for job in self.policy["required_jobs"] if job["tool"] == "trivy-image")
        evaluate_core.validate_trusted_report(
            job_policy, report, commit, self.policy, security_dir=SECURITY_DIR
        )

    def test_terraform_gate_finding_builder_discriminates_message(self) -> None:
        first_item = {
            "rule": "NON_CREATE_ACTION",
            "path": "aws_s3_bucket.audit",
            "message": "plan action must be create only, got ['delete']",
        }
        second_item = {
            "rule": "NON_CREATE_ACTION",
            "path": "aws_s3_bucket.audit",
            "message": "plan action must be create only, got ['update']",
        }
        first = terraform_gate.make_gate_finding(first_item)
        second = terraform_gate.make_gate_finding(second_item)
        self.assertNotEqual(first["id"], second["id"])
        self.assertEqual(first["rule"], second["rule"])
        self.assertEqual(first["path"], second["path"])

    def test_zap_severity_mapping_blocks_high_and_reports_medium(self) -> None:
        raw = {
            "site": [
                {
                    "alerts": [
                        {
                            "pluginid": "40018",
                            "riskcode": "3",
                            "alert": "SQL Injection",
                            "instances": [{"uri": "http://secure/api/v1/vehicles?plate=x", "method": "GET"}],
                        },
                        {
                            "pluginid": "10038",
                            "riskcode": "2",
                            "alert": "Medium finding",
                            "instances": [{"uri": "http://secure/api/v1/drivers/1", "method": "GET"}],
                        },
                        {
                            "pluginid": "10020",
                            "riskcode": "1",
                            "alert": "Low finding",
                            "instances": [{"uri": "http://secure/api/v1/health", "method": "GET"}],
                        },
                    ]
                }
            ]
        }
        coverage = {"protected_total": 9, "covered_total": 9, "coverage_ratio": 1.0, "required_ratio": 0.8, "meets_threshold": True}
        report, findings, blocking = dast_stage.parse_zap_report(raw, self.policy, "c" * 40, coverage)
        severities = {f["metadata"]["pluginid"]: f["severity"] for f in findings}
        self.assertEqual(severities["40018"], "HIGH")
        self.assertEqual(severities["10038"], "MEDIUM")
        self.assertEqual(severities["10020"], "LOW")
        self.assertEqual(len(blocking), 1)
        self.assertNotIn("http", json.dumps(report))

    def test_zap_long_paths_are_bounded_valid_and_distinct(self) -> None:
        prefix = "/api/v1/" + "a" * 232
        first_path = prefix + "b" * 80
        second_path = prefix + "c" * 80
        self.assertEqual(len(first_path), 320)
        self.assertEqual(len(second_path), 320)
        raw = {
            "site": [
                {
                    "alerts": [
                        {
                            "pluginid": "40018",
                            "riskcode": "2",
                            "alert": "Long path finding",
                            "instances": [
                                {"uri": f"http://secure{first_path}", "method": "GET"},
                                {"uri": f"http://secure{second_path}", "method": "GET"},
                            ],
                        }
                    ]
                }
            ]
        }
        coverage = {
            "protected_total": 9,
            "covered_total": 9,
            "coverage_ratio": 1.0,
            "required_ratio": 0.8,
            "meets_threshold": True,
        }
        commit = "d" * 40
        report, findings, _ = dast_stage.parse_zap_report(raw, self.policy, commit, coverage)
        ids = [finding["id"] for finding in findings]
        self.assertEqual(len(ids), 2)
        self.assertEqual(len(set(ids)), 2)
        for finding_id in ids:
            self.assertLessEqual(len(finding_id), common.MAX_FINDING_ID_LEN)
            self.assertTrue(finding_id.startswith("zap:40018:GET:"))
        job_policy = next(job for job in self.policy["required_jobs"] if job["tool"] == "zap")
        evaluate_core.validate_trusted_report(
            job_policy, report, commit, self.policy, security_dir=SECURITY_DIR
        )

    def test_zap_high_finding_recomputed_as_blocking(self) -> None:
        report = common.make_report(
            tool="zap",
            tool_version="ZAP-2.17.1",
            commit="d" * 40,
            findings=[
                common.make_finding(scanner="zap", rule="40018:SQL Injection", severity="HIGH", path="GET /api/v1/vehicles", message="SQL Injection")
            ],
            blocking=[],
            complete=True,
            metadata={"coverage": {"protected_total": 9, "coverage_total": 9, "coverage_ratio": 1.0, "meets_threshold": True}},
        )
        report["findings"][0]["id"] = "zap:40018:GET:/api/v1/vehicles"
        blocking, errors = evaluate_core.recompute_blocking("zap", report, self.policy)
        self.assertEqual(blocking, ["zap:40018:GET:/api/v1/vehicles"])
        self.assertEqual(errors, [])

    def test_duplicate_finding_ids_fail_closed_in_recompute_and_trusted_validation(self) -> None:
        first = common.make_finding(
            scanner="zap",
            rule="10038:Medium finding",
            severity="LOW",
            path="GET /api/v1/drivers/1",
            message="first duplicate",
        )
        second = common.make_finding(
            scanner="zap",
            rule="10038:Medium finding",
            severity="HIGH",
            path="GET /api/v1/drivers/1",
            message="second duplicate would block",
        )
        self.assertEqual(first["id"], second["id"])
        report = common.make_report(
            tool="zap",
            tool_version="ZAP-2.17.1",
            commit="d" * 40,
            findings=[first, second],
            blocking=[],
            complete=True,
            metadata={
                "coverage": {
                    "protected_total": 9,
                    "coverage_ratio": 1.0,
                    "meets_threshold": True,
                }
            },
        )
        expected_message = f"duplicate finding id: {re.escape(common.sanitize_id(first['id']))}"
        with self.assertRaisesRegex(common.PipelineError, expected_message):
            evaluate_core.recompute_blocking("zap", report, self.policy)
        with self.assertRaisesRegex(common.PipelineError, expected_message):
            evaluate_core.validate_trusted_report(
                {"tool": "zap"}, report, "d" * 40, self.policy, security_dir=SECURITY_DIR
            )

    def test_duplicate_finding_message_redacts_bearer_secret(self) -> None:
        findings = [
            common.make_finding(
                scanner="zap",
                rule="10038:Medium finding",
                severity="LOW",
                path="GET /api/v1/drivers/1",
                message="first duplicate",
            ),
            common.make_finding(
                scanner="zap",
                rule="10038:Medium finding",
                severity="HIGH",
                path="GET /api/v1/drivers/1",
                message="second duplicate",
            ),
        ]
        for finding in findings:
            finding["id"] = "Bearer abc123"
        report = common.make_report(
            tool="zap",
            tool_version="ZAP-2.17.1",
            commit="d" * 40,
            findings=findings,
            blocking=[],
            complete=True,
            metadata={
                "coverage": {
                    "protected_total": 9,
                    "coverage_ratio": 1.0,
                    "meets_threshold": True,
                }
            },
        )
        with self.assertRaises(common.PipelineError) as ctx:
            evaluate_core.recompute_blocking("zap", report, self.policy)
        message = str(ctx.exception)
        self.assertTrue(message.startswith("duplicate finding id"))
        self.assertNotIn("abc123", message)

    def test_trusted_workflow_events_exclude_manual_security_scan_dispatch(self) -> None:
        self.assertEqual(
            self.policy["trusted_workflow"]["allowed_events"],
            ["pull_request", "push", "schedule"],
        )
        self.assertNotIn("workflow_dispatch", self.policy["trusted_workflow"]["allowed_events"])

    def _zap_message(self, method: str, path: str, status: int, token: str = "Tok3n") -> dict:
        return {
            "requestHeader": f"{method} http://secure:8080{path} HTTP/1.1\r\nAuthorization: Bearer {token}\r\n",
            "responseHeader": f"HTTP/1.1 {status} X\r\n",
        }

    def test_zap_coverage_counts_only_2xx_and_reports_non_counted_authenticated(self) -> None:
        protected = [
            {"method": "GET", "path": "/api/v1/vehicles"},
            {"method": "GET", "path": "/api/v1/drivers/{id}"},
        ]
        messages = [
            self._zap_message("GET", "/api/v1/vehicles", 200),
            self._zap_message("GET", "/api/v1/drivers/1", 404),
            self._zap_message("GET", "/api/v1/vehicles", 502),
            self._zap_message("GET", "/api/v1/vehicles", 401),
            self._zap_message("GET", "/api/v1/vehicles", 204),
        ]
        coverage = dast_stage.coverage_from_messages(messages, "Tok3n", protected, [], [], self.policy)
        self.assertEqual(coverage["covered_total"], 1)
        self.assertEqual([op["covered"] for op in coverage["operations"]], [True, False])
        operations = {(op["method"], op["path"]): op for op in coverage["operations"]}
        self.assertEqual(operations[("GET", "/api/v1/vehicles")]["status_codes"], [200, 204, 401, 502])
        self.assertEqual(operations[("GET", "/api/v1/vehicles")]["counted_status_codes"], [200, 204])
        self.assertEqual(operations[("GET", "/api/v1/drivers/{id}")]["status_codes"], [404])
        self.assertEqual(operations[("GET", "/api/v1/drivers/{id}")]["counted_status_codes"], [])
        reasons = {(e["method"], e["status"], e["reason"]) for e in coverage["authenticated_requests_not_counted"]}
        self.assertIn(("GET", 404, "status_404_never_counted"), reasons)
        self.assertIn(("GET", 502, "status_5xx_never_counted"), reasons)
        self.assertIn(("GET", 401, "status_401_never_counted"), reasons)

    def test_zap_coverage_403_requires_per_operation_policy_and_valid_bearer(self) -> None:
        import copy

        protected = [{"method": "GET", "path": "/api/v1/drivers/{id}"}]
        messages = [self._zap_message("GET", "/api/v1/drivers/1", 403)]
        without = dast_stage.coverage_from_messages(messages, "Tok3n", protected, [], [], self.policy)
        self.assertEqual(without["covered_total"], 0)
        self.assertEqual(without["authenticated_requests_not_counted"][0]["reason"], "unauthorized_expected_4xx")

        policy = copy.deepcopy(self.policy)
        policy["dast"]["expected_4xx_operations"] = [
            {
                "method": "GET",
                "path": "/api/v1/drivers/{id}",
                "statuses": [403],
                "reason": "Driver ownership denial is an expected protected response for this operation.",
                "reference": "test",
            }
        ]
        authorized = dast_stage.coverage_from_messages(messages, "Tok3n", protected, [], [], policy)
        self.assertEqual(authorized["covered_total"], 1)
        self.assertEqual(authorized["authenticated_requests_not_counted"], [])

        bad_bearer = dast_stage.coverage_from_messages(
            [self._zap_message("GET", "/api/v1/drivers/1", 403, token="wrong")],
            "Tok3n",
            protected,
            [],
            [],
            policy,
        )
        self.assertEqual(bad_bearer["covered_total"], 0)
        self.assertEqual(bad_bearer["authenticated_requests_examined"], 0)

        policy["dast"]["expected_4xx_operations"][0]["statuses"] = [401, 404, 403]
        policy["dast"]["expected_4xx_operations"][0]["reason"] = "Even 401/404 must never count."
        for status in (401, 404):
            report = dast_stage.coverage_from_messages(
                [self._zap_message("GET", "/api/v1/drivers/1", status)], "Tok3n", protected, [], [], policy
            )
            self.assertEqual(report["covered_total"], 0)

    def test_openapi_classification_covers_protected_excluded_and_unclassified(self) -> None:
        openapi = REPO_ROOT / "docs/openapi/fleetsec-openapi-v1.yaml"
        protected, excluded, unclassified = dast_stage.load_operations(openapi, self.policy)
        self.assertEqual(unclassified, [])
        self.assertGreaterEqual(len(protected), 9)
        paths = {(p["method"], p["path"]) for p in protected}
        self.assertIn(("GET", "/api/v1/auth/me"), paths)
        self.assertIn(("GET", "/api/v1/fleet/payments"), paths)
        self.assertNotIn(("POST", "/api/v1/auth/login"), paths)
        self.assertEqual(len(excluded), len(self.policy["dast"]["excluded_operations"]))

    def test_openapi_new_operation_unclassified_fails(self) -> None:
        import tempfile

        text = (REPO_ROOT / "docs/openapi/fleetsec-openapi-v1.yaml").read_text(encoding="utf-8")
        text = text.replace("paths:\n", "paths:\n  /api/v1/new-unclassified:\n    get:\n      security: []\n      responses:\n        '200': {description: ok}\n", 1)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "openapi.yaml"
            path.write_text(text, encoding="utf-8")
            _, _, unclassified = dast_stage.load_operations(path, self.policy)
            self.assertTrue(any("/api/v1/new-unclassified" in item for item in unclassified))

    def _sbom_fixture(self) -> dict:
        return {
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

    def test_trivy_tool_failures_block_and_record_exit_code(self) -> None:
        fs_raw = {
            "Trivy": {"Version": "0.77.0"},
            "Results": [
                {
                    "Target": "src/packages.lock.json",
                    "Packages": self.base_packages(),
                    "Vulnerabilities": [self.vuln("Direct.Pkg", 1.0)],
                }
            ],
        }
        fs_report = trivy_fs.evaluate(fs_raw, self.policy, "a" * 40, tool_exit_code=2)
        self.assertFalse(fs_report["complete"])
        self.assertEqual(fs_report["metadata"]["tool_exit_code"], 2)
        self.assertEqual(fs_report["metadata"]["tool_status"], "failed")
        self.assertTrue(any("code 2" in err for err in fs_report["errors"]))

        image_raw = {"Trivy": {"Version": "0.77.0"}, "Results": [{"Target": "image", "Vulnerabilities": []}]}
        image_report = trivy_image.evaluate(image_raw, self.policy, "b" * 40, tool_exit_code=3)
        self.assertFalse(image_report["complete"])
        self.assertEqual(image_report["metadata"]["tool_exit_code"], 3)
        self.assertEqual(image_report["metadata"]["tool_status"], "failed")

        tampered = dict(fs_report)
        tampered["complete"] = True
        tampered["errors"] = []
        job_policy = next(j for j in self.policy["required_jobs"] if j["name"] == "trivy-fs")
        with self.assertRaises(common.PipelineError):
            evaluate_core.validate_trusted_report(job_policy, tampered, "a" * 40, self.policy, security_dir=SECURITY_DIR)

    def test_sbom_failed_generation_partial_and_inventory_graph_blocks(self) -> None:
        lock = {
            "version": 1,
            "dependencies": {
                "net10.0": {
                    "Pkg": {"type": "Direct", "resolved": "1.0.0", "contentHash": "x"},
                    "Project": {"type": "Project"},
                }
            },
        }
        tmp = tempfile.TemporaryDirectory()
        repo = Path(tmp.name)
        try:
            (repo / "src/app").mkdir(parents=True)
            (repo / "src/app/packages.lock.json").write_text(json.dumps(lock), encoding="utf-8")
            sbom_path = repo / "sbom.cdx.json"
            sbom_path.write_text(json.dumps(self._sbom_fixture()), encoding="utf-8")
            valid = validate_sbom.validate_sbom(sbom_path, repo, "a" * 40, 0)
            self.assertTrue(valid["complete"], valid["errors"])
            self.assertEqual(valid["metadata"]["tool_status"], "ok_no_blocking")
            self.assertEqual(len(valid["metadata"]["sbom_sha256"]), 64)

            failed = validate_sbom.validate_sbom(sbom_path, repo, "a" * 40, 1)
            self.assertFalse(failed["complete"])
            self.assertEqual(failed["metadata"]["tool_exit_code"], 1)
            self.assertEqual(failed["metadata"]["tool_status"], "failed")
            self.assertTrue(any("exited with code 1" in err for err in failed["errors"]))

            partial_path = repo / "partial.cdx.json"
            partial_path.write_text('{"bomFormat": "CycloneDX", "components": [', encoding="utf-8")
            partial = validate_sbom.validate_sbom(partial_path, repo, "a" * 40, 0)
            self.assertFalse(partial["complete"])

            bad_graph = self._sbom_fixture()
            bad_graph["dependencies"][0]["dependsOn"] = ["missing-ref"]
            sbom_path.write_text(json.dumps(bad_graph), encoding="utf-8")
            graph_report = validate_sbom.validate_sbom(sbom_path, repo, "a" * 40, 0)
            self.assertFalse(graph_report["complete"])
            self.assertTrue(any("dangling" in err for err in graph_report["errors"]))

            bad_inventory = self._sbom_fixture()
            bad_inventory["components"][0]["version"] = "2.0.0"
            bad_inventory["components"][0]["purl"] = "pkg:nuget/Pkg@2.0.0"
            sbom_path.write_text(json.dumps(bad_inventory), encoding="utf-8")
            inventory_report = validate_sbom.validate_sbom(sbom_path, repo, "a" * 40, 0)
            self.assertFalse(inventory_report["complete"])
            self.assertTrue(any("does not match packages.lock.json" in err for err in inventory_report["errors"]))
        finally:
            tmp.cleanup()

    def test_image_pin_rules(self) -> None:
        self.assertIsNone(check_image_pins.check_image_ref("repo/image@sha256:" + "a" * 64))
        self.assertIsNotNone(check_image_pins.check_image_ref("repo/image:latest"))
        self.assertIsNotNone(check_image_pins.check_image_ref("repo/image:1.2.3"))
        self.assertIsNotNone(check_image_pins.check_image_ref("repo/image@sha256:1234"))

    def _git_repo(self, files: dict[str, str]):
        tmp = tempfile.TemporaryDirectory()
        repo = Path(tmp.name)
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        for rel, content in files.items():
            path = repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        return tmp, repo

    def test_image_pin_recursive_dockerfile_outside_docker_blocks_latest(self) -> None:
        tmp, repo = self._git_repo({"services/api/Dockerfile": "FROM alpine:latest\n"})
        try:
            report = check_image_pins.evaluate(repo, SECURITY_DIR, "a" * 40)
            self.assertTrue(report["blocking"])
            self.assertTrue(any(f["path"].startswith("services/api/Dockerfile:") for f in report["findings"]))
        finally:
            tmp.cleanup()

    def test_image_pin_internal_stage_and_multiline_from_not_flagged(self) -> None:
        digest = "sha256:" + "a" * 64
        dockerfile = (
            "ARG BASE=mcr.microsoft.com/dotnet/sdk:10.0@" + digest + "\n"
            "FROM --platform=$BUILDPLATFORM \\\n"
            "  ${BASE} AS build\n"
            "FROM build AS runtime\n"
        )
        tmp, repo = self._git_repo({"tools/Dockerfile.custom": dockerfile})
        try:
            report = check_image_pins.evaluate(repo, SECURITY_DIR, "a" * 40)
            self.assertEqual(report["blocking"], [])
            self.assertTrue(report["complete"])
        finally:
            tmp.cleanup()

    def test_image_pin_unresolved_arg_and_yaml_image_block(self) -> None:
        tmp, repo = self._git_repo(
            {
                "build/Containerfile": "ARG BASE\nFROM ${BASE} AS build\n",
                "deploy/compose.override.yaml": "services:\n  cache:\n    image: redis:latest\n",
            }
        )
        try:
            report = check_image_pins.evaluate(repo, SECURITY_DIR, "a" * 40)
            paths = [f["path"] for f in report["findings"]]
            self.assertTrue(any(p.startswith("build/Containerfile:") for p in paths))
            self.assertTrue(any(p.startswith("deploy/compose.override.yaml:") for p in paths))
            ids = [f["id"] for f in report["findings"]]
            self.assertEqual(len(ids), len(set(ids)))
            policy = common.load_policy(SECURITY_DIR)
            job_policy = next(job for job in policy["required_jobs"] if job["tool"] == "image-pin")
            evaluate_core.validate_trusted_report(job_policy, report, "a" * 40, policy, security_dir=SECURITY_DIR)
        finally:
            tmp.cleanup()

    def test_gitleaks_test_config_removes_only_allowlist(self) -> None:
        import tempfile

        source = REPO_ROOT / ".gitleaks.toml"
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "test.toml"
            run_gitleaks.make_no_exception_config(source, dest)
            text = dest.read_text(encoding="utf-8")
            self.assertNotIn("[[allowlists]]", text)
            self.assertIn("[extend]", text)
            self.assertNotIn("fpk_" + "live_", text)

    def test_sanitizer_removes_tokens_headers_and_long_secrets(self) -> None:
        fake_jwt = ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxIn0", "sig" + "nature"])
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_fleetpay = "fpk_live_" + ("0123456789abcdef" * 2)
        text = common.sanitize_text(f"Authorization: Bearer {fake_jwt} {fake_aws} {fake_fleetpay}")
        self.assertNotIn(fake_jwt, text)
        self.assertNotIn(fake_aws, text)
        self.assertNotIn(fake_fleetpay, text)

    def test_checkov_failed_checks_parser(self) -> None:
        data = {"results": {"failed_checks": [{"check_id": "CKV_AWS_24", "resource": "aws_security_group.x"}]}}
        failed = run_checkov.failed_checks(data)
        self.assertEqual(failed[0]["check_id"], "CKV_AWS_24")

    def test_codeowners_covers_security_paths_with_both_accounts(self) -> None:
        text = (REPO_ROOT / ".github/CODEOWNERS").read_text(encoding="utf-8")
        rules = evaluate_core.parse_codeowners(text)
        for path in [
            ".github/CODEOWNERS",
            ".github/workflows/security-policy.yml",
            ".github/security/policy.json",
            ".gitleaks.toml",
            "src/FleetSec.Api.Secure/Program.cs",
        ]:
            owners = {o.lower() for o in evaluate_core.codeowners_for_path(rules, path)}
            self.assertIn("jeralingfree-alt", owners, path)
            self.assertIn("jeralingpro-alt", owners, path)

    def test_suppressions_metadata_complete_and_exact(self) -> None:
        entries = common.load_suppressions(SECURITY_DIR)
        self.assertGreaterEqual(len(entries), 5)
        semgrep = [e for e in entries if e["scanner"] == "semgrep"]
        self.assertEqual(len(semgrep), 4)
        for entry in semgrep:
            self.assertTrue(entry["path"].startswith("src/FleetSec.Api.Vulnerable/"))
            self.assertTrue(entry["reason"])
            self.assertTrue(entry["date"])
            self.assertTrue(entry["owner"])
            self.assertTrue(entry["reference"])


class CheckovRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = common.load_policy(SECURITY_DIR)

    def payload(self, failed: list[dict] | None = None, parsing_errors: int = 0, resources: int = 40) -> dict:
        failed = failed or []
        return {
            "results": {"failed_checks": failed, "parsing_errors": parsing_errors},
            "summary": {
                "passed": 69,
                "failed": len(failed),
                "skipped": 0,
                "parsing_errors": parsing_errors,
                "resource_count": resources,
                "checkov_version": "3.4.17",
            },
        }

    def test_classify_findings_and_clean(self) -> None:
        clean = run_checkov.classify(0, self.payload(), "", False)
        self.assertEqual(clean["status"], "clean")
        self.assertEqual(clean["resources"], 40)
        failed = self.payload([{"check_id": "CKV_AWS_24", "resource": "aws_security_group.x"}])
        findings = run_checkov.classify(1, failed, "", False)
        self.assertEqual(findings["status"], "findings")
        self.assertEqual(findings["failed_ids"], ["CKV_AWS_24"])

    def test_classify_never_turns_errors_into_green(self) -> None:
        failed = [{"check_id": "CKV_AWS_24", "resource": "aws_security_group.x"}]
        cases = {
            "unexpected exit code": (2, self.payload(), "", False),
            "exit 0 with failed checks": (0, self.payload(failed), "", False),
            "exit 1 without failed checks": (1, self.payload(), "", False),
            "missing JSON": (1, None, "", False),
            "parsing errors": (1, self.payload(parsing_errors=1), "", False),
            "timeout": (124, None, "timed out", True),
            "incomplete summary": (0, {"results": {"failed_checks": []}}, "", False),
        }
        for label, (code, data, stderr, timed_out) in cases.items():
            result = run_checkov.classify(code, data, stderr, timed_out)
            self.assertEqual(result["status"], "error", label)
            self.assertIsNotNone(result["error"], label)

    def test_fixture_case_requires_exact_expected_set(self) -> None:
        self.assertTrue(
            run_checkov.fixture_case("unsafe-22.tf", True, ["CKV_AWS_24"], {"status": "findings", "failed_ids": ["CKV_AWS_24"]})["ok"]
        )
        # extra finding on an unsafe fixture is a failure
        extra = run_checkov.fixture_case(
            "unsafe-22.tf", True, ["CKV_AWS_24"], {"status": "findings", "failed_ids": ["CKV_AWS_24", "CKV_AWS_25"]}
        )
        self.assertFalse(extra["ok"])
        # unsafe fixture that passes is a failure
        passed = run_checkov.fixture_case("unsafe-22.tf", True, ["CKV_AWS_24"], {"status": "clean", "failed_ids": []})
        self.assertFalse(passed["ok"])
        # safe fixture with any finding is a failure
        safe_fail = run_checkov.fixture_case("safe.tf", False, None, {"status": "findings", "failed_ids": ["CKV_AWS_24"]})
        self.assertFalse(safe_fail["ok"])
        self.assertTrue(run_checkov.fixture_case("safe.tf", False, None, {"status": "clean", "failed_ids": []})["ok"])
        # error never passes
        self.assertFalse(
            run_checkov.fixture_case("safe.tf", False, None, {"status": "error", "failed_ids": []})["ok"]
        )

    def checkov_report(self, metadata: dict) -> dict:
        return common.make_report(
            tool="checkov",
            tool_version="checkov-3.4.17",
            commit="a" * 40,
            findings=[],
            blocking=[],
            complete=True,
            errors=[],
            metadata=metadata,
        )

    def test_validate_trusted_report_rejects_deferred_and_zero_resources(self) -> None:
        job = {"tool": "checkov"}
        with self.assertRaises(common.PipelineError):
            evaluate_core.validate_trusted_report(
                job,
                self.checkov_report({"real_terraform_coverage": "DEFERRED"}),
                "a" * 40,
                self.policy,
                security_dir=SECURITY_DIR,
            )
        with self.assertRaises(common.PipelineError):
            evaluate_core.validate_trusted_report(
                job,
                self.checkov_report(
                    {
                        "real_terraform_coverage": "scanned:0",
                        "real_terraform": {"status": "clean", "resources": 0, "inline_skips": []},
                        "fixtures": [{"case": "safe.tf", "ok": True}],
                    }
                ),
                "a" * 40,
                self.policy,
                security_dir=SECURITY_DIR,
            )
        with self.assertRaises(common.PipelineError):
            evaluate_core.validate_trusted_report(
                job,
                self.checkov_report(
                    {
                        "real_terraform_coverage": "scanned:40",
                        "real_terraform": {"status": "clean", "resources": 40, "inline_skips": []},
                        "fixtures": [{"case": "unsafe-22.tf", "ok": False}],
                    }
                ),
                "a" * 40,
                self.policy,
                security_dir=SECURITY_DIR,
            )
        ok = self.checkov_report(
            {
                "real_terraform_coverage": "scanned:40",
                "real_terraform": {"status": "clean", "resources": 40, "inline_skips": []},
                "fixtures": [{"case": "safe.tf", "ok": True}],
            }
        )
        self.assertIs(
            evaluate_core.validate_trusted_report(
                job, ok, "a" * 40, self.policy, security_dir=SECURITY_DIR
            ),
            ok,
        )

    def test_validate_trusted_report_rejects_missing_security_dir(self) -> None:
        job = {"tool": "checkov"}
        report = self.checkov_report(
            {
                "real_terraform_coverage": "scanned:40",
                "real_terraform": {"status": "clean", "resources": 40, "inline_skips": []},
                "fixtures": [{"case": "safe.tf", "ok": True}],
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing-security-dir"
            with self.assertRaisesRegex(common.PipelineError, "trusted security directory"):
                evaluate_core.validate_trusted_report(
                    job, report, "a" * 40, self.policy, security_dir=missing
                )

    def test_fixture_specs_requires_structured_policy_shape(self) -> None:
        legacy = {
            "unsafe_fixtures": ["unsafe-22.tf", "unsafe-3389-ipv6.tf"],
            "safe_fixtures": ["safe.tf"],
        }
        with self.assertRaises(common.PipelineError):
            run_checkov.fixture_specs(legacy)
        with self.assertRaises(common.PipelineError):
            run_checkov.fixture_specs({"unsafe_fixtures": [{"file": "u.tf"}], "safe_fixtures": []})
        with self.assertRaises(common.PipelineError):
            run_checkov.fixture_specs({"unsafe_fixtures": [{"file": "u.tf", "expected_checks": []}], "safe_fixtures": []})
        with self.assertRaises(common.PipelineError):
            run_checkov.fixture_specs({"unsafe_fixtures": [], "safe_fixtures": [{"file": "safe.tf"}]})
        structured = {
            "unsafe_fixtures": [{"file": "u.tf", "expected_checks": ["CKV_AWS_25", "CKV_AWS_24"]}],
            "safe_fixtures": ["safe.tf"],
        }
        self.assertEqual(
            run_checkov.fixture_specs(structured),
            [("u.tf", True, ["CKV_AWS_24", "CKV_AWS_25"]), ("safe.tf", False, None)],
        )

    def test_resolve_real_roots_requires_declared_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "modules" / "m").mkdir(parents=True)
            (repo / "modules" / "m" / "main.tf").write_text("", encoding="utf-8")
            self.assertEqual(
                run_checkov.resolve_real_roots(repo, {"real_terraform_roots": ["modules/m"]}), ["modules/m"]
            )
            for cfg in ({}, {"real_terraform_roots": []}, {"real_terraform_roots": "modules/m"}):
                with self.assertRaises(common.PipelineError):
                    run_checkov.resolve_real_roots(repo, cfg)

    def test_terraform_gate_report_rejects_head_candidate_policy_when_base_has_gate(self) -> None:
        job = {"tool": "terraform-gate"}
        head_candidate = common.make_report(
            tool="terraform-gate",
            tool_version="terraform-gate-1",
            commit="a" * 40,
            findings=[],
            blocking=[],
            complete=True,
            errors=[],
            metadata={"status": "clean", "policy_source": "head-candidate"},
        )
        with self.assertRaises(common.PipelineError):
            evaluate_core.validate_trusted_report(
                job, head_candidate, "a" * 40, self.policy, security_dir=SECURITY_DIR
            )
        base_trusted = {**head_candidate, "metadata": {"status": "clean", "policy_source": "base-trusted", "policy_additions": {"wildcard_exceptions": [], "tolerated_unknowns": []}, "gate_policy_source": "base"}}
        self.assertIs(
            evaluate_core.validate_trusted_report(
                job, base_trusted, "a" * 40, self.policy, security_dir=SECURITY_DIR
            ),
            base_trusted,
        )
        with_additions = {
            **head_candidate,
            "metadata": {
                "status": "clean",
                "policy_source": "base-trusted-with-candidate-additions",
                "gate_policy_source": "base",
                "policy_additions": {
                    "wildcard_exceptions": [
                        {
                            "id": "added-exception",
                            "resource_type": "aws_iam_role_policy",
                            "policy_kind": "iam_policy",
                            "sid": "AllowEcrAuthorizationToken",
                            "effect": "Allow",
                            "actions": ["ecr:GetAuthorizationToken"],
                            "resources": ["*"],
                            "reason": "documented",
                            "source": {
                                "url": "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html",
                                "section": "Amazon ECR permissions",
                            },
                        }
                    ],
                    "tolerated_unknowns": [],
                },
            },
        }
        self.assertIs(
            evaluate_core.validate_trusted_report(
                job, with_additions, "a" * 40, self.policy, security_dir=SECURITY_DIR
            ),
            with_additions,
        )
        mislabelled = {
            **with_additions,
            "metadata": {**with_additions["metadata"], "policy_source": "base-trusted"},
        }
        with self.assertRaises(common.PipelineError):
            evaluate_core.validate_trusted_report(
                job, mislabelled, "a" * 40, self.policy, security_dir=SECURITY_DIR
            )
        empty_additions = {
            **with_additions,
            "metadata": {
                **with_additions["metadata"],
                "policy_additions": {"wildcard_exceptions": [], "tolerated_unknowns": []},
            },
        }
        with self.assertRaises(common.PipelineError):
            evaluate_core.validate_trusted_report(
                job, empty_additions, "a" * 40, self.policy, security_dir=SECURITY_DIR
            )
        without_gate = dict(self.policy)
        without_gate.pop("terraform_gate")
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIs(
                evaluate_core.validate_trusted_report(
                    job, head_candidate, "a" * 40, without_gate, security_dir=Path(tmp)
                ),
                head_candidate,
            )

    def test_terraform_gate_rejects_non_base_gate_policy_source_when_trusted_tree_has_gate_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            security_dir = Path(tmp)
            (security_dir / "gate_policy.py").write_text("# trusted gate policy tool\n", encoding="utf-8")
            job = {"tool": "terraform-gate"}
            base_report = common.make_report(
                tool="terraform-gate",
                tool_version="terraform-gate-1",
                commit="a" * 40,
                findings=[],
                blocking=[],
                complete=True,
                errors=[],
                metadata={
                    "status": "clean",
                    "policy_source": "base-trusted",
                    "gate_policy_source": "base",
                    "policy_additions": {"wildcard_exceptions": [], "tolerated_unknowns": []},
                },
            )
            self.assertIs(
                evaluate_core.validate_trusted_report(job, base_report, "a" * 40, self.policy, security_dir=security_dir),
                base_report,
            )
            head_bootstrap = {
                **base_report,
                "metadata": {**base_report["metadata"], "gate_policy_source": "head-bootstrap"},
            }
            with self.assertRaises(common.PipelineError):
                evaluate_core.validate_trusted_report(
                    job, head_bootstrap, "a" * 40, self.policy, security_dir=security_dir
                )
            policy_without_gate = dict(self.policy)
            policy_without_gate.pop("terraform_gate", None)
            head_candidate = {
                **base_report,
                "metadata": {
                    **base_report["metadata"],
                    "policy_source": "head-candidate",
                    "gate_policy_source": "head-bootstrap",
                },
            }
            with self.assertRaises(common.PipelineError):
                evaluate_core.validate_trusted_report(
                    job, head_candidate, "a" * 40, policy_without_gate, security_dir=security_dir
                )

    def test_terraform_gate_tool_requires_classified_status_and_blocks_findings(self) -> None:
        report = common.make_report(
            tool="terraform-gate",
            tool_version="terraform-gate-1",
            commit="a" * 40,
            findings=[],
            blocking=[],
            complete=True,
            errors=[],
            metadata={
                "status": "clean",
                "policy_source": "base-trusted",
                "gate_policy_source": "base",
                "policy_additions": {"wildcard_exceptions": [], "tolerated_unknowns": []},
            },
        )
        self.assertIs(
            evaluate_core.validate_trusted_report(
                {"tool": "terraform-gate"},
                report,
                "a" * 40,
                self.policy,
                security_dir=SECURITY_DIR,
            ),
            report,
        )
        with self.assertRaises(common.PipelineError):
            evaluate_core.validate_trusted_report(
                {"tool": "terraform-gate"},
                {**report, "metadata": {}},
                "a" * 40,
                self.policy,
                security_dir=SECURITY_DIR,
            )
        finding = common.make_finding(
            scanner="terraform-gate", rule="SG_OPEN_WORLD", severity="HIGH", path="plan.json", message="open SG"
        )
        blocking, _ = evaluate_core.recompute_blocking(
            "terraform-gate", {**report, "findings": [finding]}, self.policy
        )
        self.assertEqual(blocking, [finding["id"]])


if __name__ == "__main__":
    unittest.main()
