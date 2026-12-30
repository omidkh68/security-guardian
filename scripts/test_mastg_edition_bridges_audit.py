#!/usr/bin/env python3
"""Unit tests for references/mastg-edition-bridges-audit.json (#276)."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent.parent
AUDIT_PATH = (
    ROOT
    / "plugins"
    / "security-guardian"
    / "skills"
    / "security-guardian"
    / "references"
    / "mastg-edition-bridges-audit.json"
)
CROSSWALK_PATH = (
    ROOT
    / "plugins"
    / "security-guardian"
    / "skills"
    / "security-guardian"
    / "references"
    / "standards-crosswalk.json"
)


class MastgEditionBridgeAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.audit = json.loads(AUDIT_PATH.read_text(encoding="utf-8"))
        cls.crosswalk = json.loads(CROSSWALK_PATH.read_text(encoding="utf-8"))

    def test_schema_revisions_and_summary_counts(self) -> None:
        self.assertEqual(self.audit["schema_version"], 1)
        self.assertEqual(self.audit["kind"], "MASTG_EDITION_BRIDGE_AUDIT")
        self.assertEqual(
            self.audit["pinned_sources"]["MASTG"]["revision"],
            self.crosswalk["sources"]["MASTG"]["revision"],
        )
        self.assertEqual(
            self.audit["pinned_sources"]["MASWE"]["revision"],
            self.crosswalk["sources"]["MASWE"]["revision"],
        )
        summary = self.audit["summary"]
        self.assertEqual(summary["explicit_bridges"], 192)
        self.assertEqual(summary["ambiguous_bridges"], 4)
        self.assertEqual(summary["unresolved_bridges"], 4)
        self.assertEqual(summary["mapped_mastg_tests_affected"], 0)
        self.assertEqual(summary["unmapped_mastg_identities"], 277)
        self.assertEqual(summary["automated_resolution"], "RETAINED_FAIL_CLOSED")
        self.assertEqual(summary["device_execution"], "NOT_RUN")
        self.assertEqual(summary["independent_human_review"], "NOT_RUN")
        self.assertEqual(summary["safety_claim"], "NONE")

    def test_exact_ambiguous_and_unresolved_identities_fail_closed(self) -> None:
        ambig = self.audit["ambiguous_bridges"]
        unres = self.audit["unresolved_bridges"]
        self.assertEqual(len(ambig), 4)
        self.assertEqual(len(unres), 4)

        self.assertEqual(
            sorted(row["mastg_id"] for row in ambig),
            ["MASTG-TEST-0206", "MASTG-TEST-0281", "MASTG-TEST-0307", "MASTG-TEST-0308"],
        )
        self.assertEqual(
            sorted(row["mastg_id"] for row in unres),
            ["MASTG-TEST-0240", "MASTG-TEST-0241", "MASTG-TEST-0324", "MASTG-TEST-0325"],
        )

        for row in ambig:
            self.assertEqual(row["status"], "AMBIGUOUS_BETA_BRIDGE")
            self.assertGreaterEqual(len(row["publisher_candidates"]), 2)
            self.assertEqual(row["resolution_status"], "PENDING_UPSTREAM_PUBLISHER_CLARIFICATION")

        for row in unres:
            self.assertEqual(row["status"], "UNRESOLVED_BETA_BRIDGE")
            self.assertEqual(row["publisher_candidates"], [])
            self.assertEqual(row["beta_weakness"], "MASWE-0097")
            self.assertEqual(row["resolution_status"], "PENDING_UPSTREAM_PUBLISHER_METADATA")

    def test_zero_overlap_with_mapped_crosswalk_mastg_tests(self) -> None:
        mapped_ids = {
            ref["id"]
            for ref in self.crosswalk["references"].values()
            if ref.get("standard") == "MASTG"
        }
        audited_ids = {
            row["mastg_id"]
            for row in self.audit["ambiguous_bridges"] + self.audit["unresolved_bridges"]
        }
        self.assertEqual(len(mapped_ids), 15)
        self.assertEqual(mapped_ids & audited_ids, set())


if __name__ == "__main__":
    unittest.main()
