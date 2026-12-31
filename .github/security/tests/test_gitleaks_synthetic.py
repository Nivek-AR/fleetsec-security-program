#!/usr/bin/env python3
"""Tests for the runtime-generated synthetic Gitleaks negative probes."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HELPER_PATH = REPO_ROOT / "poc" / "tests" / "gitleaks_synthetic_probe.py"


def _load_helper():
    spec = importlib.util.spec_from_file_location(
        "fleetsec_test_gitleaks_synthetic_probe", HELPER_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load synthetic Gitleaks probe helper")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


helper = _load_helper()


class GitleaksSyntheticProbeTests(unittest.TestCase):
    def test_values_are_generated_at_runtime_and_differ_between_runs(self) -> None:
        for kind in helper.KINDS:
            first = helper.generate_value(kind)
            second = helper.generate_value(kind)
            self.assertNotEqual(first, second, f"value for {kind} must be random per run")
            self.assertTrue(first)
        self.assertTrue(helper.generate_value("aws-key").startswith("AKIA"))
        self.assertEqual(len(helper.generate_value("aws-key")), 20)
        self.assertTrue(helper.generate_value("jwt").startswith("eyJ"))
        self.assertEqual(len(helper.generate_value("jwt").split(".")), 3)
        self.assertGreaterEqual(len(helper.generate_value("db-password")), 32)

    def test_helper_source_does_not_embed_a_fixed_synthetic_value(self) -> None:
        source = HELPER_PATH.read_text(encoding="utf-8")
        for kind in helper.KINDS:
            generated = helper.generate_value(kind)
            self.assertNotIn(generated, source)

    def test_write_probe_uses_synthetic_temp_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for kind in helper.KINDS:
                value = helper.generate_value(kind)
                path = helper.write_probe(root, kind, value)
                relative = path.relative_to(root).as_posix()
                self.assertTrue(relative.startswith("local/tmp/gitleaks-synthetic/"))
                self.assertIn(value, path.read_text(encoding="utf-8"))

    def test_output_sanitizer_rejects_secret_leakage(self) -> None:
        secret = helper.generate_value("jwt")
        self.assertEqual(helper.sanitize_output("Secret: REDACTED", secret), "Secret: REDACTED")
        with self.assertRaises(helper.SecretLeakError):
            helper.sanitize_output(f"Secret: {secret}", secret)


if __name__ == "__main__":
    unittest.main()
