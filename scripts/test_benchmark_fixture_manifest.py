#!/usr/bin/env python3
"""Unit tests for benchmarks/fixture-manifest.json and scripts/validate_fixture_manifest.py."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import validate_fixture_manifest as vfm


class BenchmarkFixtureManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.base_manifest = json.loads(vfm.DEFAULT_MANIFEST.read_text(encoding="utf-8"))

    def _clone(self) -> dict:
        return copy.deepcopy(self.base_manifest)

    def test_live_manifest_passes_validation(self) -> None:
        result = vfm.validate_manifest_file(vfm.DEFAULT_MANIFEST)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["suites"], 3)
        self.assertEqual(result["total_cases"], 77)
        self.assertEqual(
            result["by_suite"],
            {
                "indicator-fixtures": {"total": 36, "positive": 18, "negative": 18},
                "sql-flow-fixtures": {"total": 14, "positive": 8, "negative": 6},
                "semantic-holdout-v1": {"total": 27, "positive": 15, "negative": 12},
            },
        )
        self.assertRegex(result["manifest_sha256"], r"^[0-9a-f]{64}$")

    def test_cli_json_output_and_exit_code(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "validate_fixture_manifest.py"), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "PASS")
        self.assertEqual(payload["total_cases"], 77)

    def test_rejects_sha256_mismatch(self) -> None:
        manifest = self._clone()
        manifest["suites"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "sha256 mismatch"):
            vfm.validate_manifest_data(manifest)

    def test_rejects_missing_case(self) -> None:
        manifest = self._clone()
        manifest["cases"].pop()
        with self.assertRaisesRegex(ValueError, "missing 1 fixture cases"):
            vfm.validate_manifest_data(manifest)

    def test_rejects_duplicate_case_id(self) -> None:
        manifest = self._clone()
        manifest["cases"].append(copy.deepcopy(manifest["cases"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate case_id"):
            vfm.validate_manifest_data(manifest)

    def test_rejects_orphan_case_id(self) -> None:
        manifest = self._clone()
        orphan = copy.deepcopy(manifest["cases"][0])
        orphan["case_id"] = "indicator:FAKE.RULE:positive"
        manifest["cases"].append(orphan)
        with self.assertRaisesRegex(ValueError, "orphan case_id"):
            vfm.validate_manifest_data(manifest)

    def test_rejects_unknown_control_id(self) -> None:
        manifest = self._clone()
        manifest["cases"][0]["control_id"] = "UNKNOWN-999"
        with self.assertRaisesRegex(ValueError, "unknown control_id"):
            vfm.validate_manifest_data(manifest)

    def test_rejects_unverified_weakness_id(self) -> None:
        manifest = self._clone()
        manifest["cases"][0]["weakness_ids"] = ["CWE-999999"]
        with self.assertRaisesRegex(ValueError, "not verified in crosswalk"):
            vfm.validate_manifest_data(manifest)

    def test_rejects_missing_license(self) -> None:
        manifest = self._clone()
        manifest["cases"][0]["license"] = ""
        with self.assertRaisesRegex(ValueError, "license mismatch or empty"):
            vfm.validate_manifest_data(manifest)

    def test_rejects_zero_negative_controls_in_suite(self) -> None:
        manifest = self._clone()
        manifest["suites"][0]["negative_control_count"] = 0
        with self.assertRaisesRegex(ValueError, "at least 1 negative control"):
            vfm.validate_manifest_data(manifest)

    def test_rejects_inconsistent_confirmation_for_negative_control(self) -> None:
        manifest = self._clone()
        neg_case = next(c for c in manifest["cases"] if c["is_negative_control"])
        neg_case["expected_confirmation"] = "HEURISTIC_REVIEW_ONLY"
        with self.assertRaisesRegex(ValueError, "expected_confirmation='SAFE_NEGATIVE'"):
            vfm.validate_manifest_data(manifest)

    def test_rejects_missing_fix_or_test_evidence(self) -> None:
        manifest = self._clone()
        manifest["cases"][0]["approved_fix_evidence"] = "   "
        with self.assertRaisesRegex(ValueError, "approved_fix_evidence"):
            vfm.validate_manifest_data(manifest)

        manifest2 = self._clone()
        manifest2["cases"][0]["approved_test_evidence"] = ""
        with self.assertRaisesRegex(ValueError, "approved_test_evidence"):
            vfm.validate_manifest_data(manifest2)

    def test_rejects_false_certification_claims(self) -> None:
        manifest = self._clone()
        manifest["non_certification_boundaries"]["fresh_blind_holdout"] = "PASS"
        with self.assertRaisesRegex(ValueError, "fresh_blind_holdout must be 'NOT_RUN'"):
            vfm.validate_manifest_data(manifest)

        manifest2 = self._clone()
        manifest2["non_certification_boundaries"]["codeql_comparison"] = "PASS"
        with self.assertRaisesRegex(ValueError, "codeql_comparison must be 'NOT_RUN'"):
            vfm.validate_manifest_data(manifest2)

        manifest3 = self._clone()
        manifest3["safety_claim"] = "CERTIFIED"
        with self.assertRaisesRegex(ValueError, "safety_claim must be 'NONE'"):
            vfm.validate_manifest_data(manifest3)

        manifest4 = self._clone()
        manifest4["non_certification_boundaries"]["pooled_accuracy"] = 0.99
        with self.assertRaisesRegex(ValueError, "pooled_accuracy must be null"):
            vfm.validate_manifest_data(manifest4)


if __name__ == "__main__":
    unittest.main()
