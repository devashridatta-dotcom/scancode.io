# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase

from scanpipe.pipes import srac


class SRACCorrelationTest(TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.sidecar = Path(self.temp_dir.name) / "example.srac.json"
        self.assertion = {
            "schemaVersion": "0.2-draft",
            "assertionId": "synthetic-assertion-1",
            "subject": {
                "name": "synthetic-brake-monitor",
                "purl": "pkg:generic/synthetic-brake-monitor@1.0.0",
                "version": "1.0.0",
            },
            "safetyRelevance": {"status": "undetermined", "classification": "not-assigned"},
            "rationale": "Synthetic test fixture; no real safety decision is asserted.",
            "evidence": [{"id": "evidence-1", "type": "test", "uri": "https://example.test/evidence/1"}],
            "assertion": {
                "status": "draft",
                "author": {"name": "Synthetic test author"},
                "created": "2026-01-01T00:00:00Z",
            },
        }
        self.write_assertion()

    def write_assertion(self):
        self.sidecar.write_text(json.dumps(self.assertion), encoding="utf-8")

    def package(self, purl, version="1.0.0"):
        return SimpleNamespace(
            uuid="00000000-0000-0000-0000-000000000001",
            package_url=purl,
            version=version,
        )

    def test_valid_assertion_matches_exact_purl_and_version(self):
        self.assertEqual([], srac.validate_assertion(self.assertion))
        report = srac.build_report(
            self.assertion,
            [self.package("pkg:generic/synthetic-brake-monitor@1.0.0")],
            self.sidecar,
        )
        self.assertEqual("matched", report["status"])
        self.assertEqual("purl+version", report["correlation"]["identifier"])
        self.assertFalse(report["safetyDecisionModified"])

    def test_unmatched_assertion_is_explicit(self):
        report = srac.build_report(self.assertion, [], self.sidecar)
        self.assertEqual("unmatched", report["status"])

    def test_multiple_exact_packages_are_ambiguous(self):
        packages = [
            self.package("pkg:generic/synthetic-brake-monitor@1.0.0"),
            self.package("pkg:generic/synthetic-brake-monitor@1.0.0"),
        ]
        report = srac.build_report(self.assertion, packages, self.sidecar)
        self.assertEqual("ambiguous", report["status"])

    def test_other_version_is_stale(self):
        report = srac.build_report(
            self.assertion,
            [self.package("pkg:generic/synthetic-brake-monitor@0.9.0", "0.9.0")],
            self.sidecar,
        )
        self.assertEqual("stale", report["status"])

    def test_malformed_assertion_is_invalid(self):
        self.assertion["subject"].pop("purl")
        self.write_assertion()
        report = srac.build_report(self.assertion, [], self.sidecar)
        self.assertEqual("invalid", report["status"])
        self.assertTrue(report["validationErrors"])

    def test_detached_checksum_mismatch_fails_closed(self):
        checksum = self.sidecar.with_name(self.sidecar.name + ".sha256")
        checksum.write_text("0" * 64 + "  example.srac.json\n", encoding="utf-8")
        report = srac.build_report(self.assertion, [], self.sidecar, checksum)
        self.assertEqual("invalid", report["status"])
        self.assertEqual("invalid", report["integrity"]["status"])

    def test_broken_internal_reference_is_invalid(self):
        self.assertion["impactAnalysis"] = [{
            "id": "analysis-1",
            "trigger": {"type": "change", "uri": "https://example.test/change/1"},
            "impactAnalysisStatus": "complete",
            "impactedElement": ["missing-evidence"],
            "addedElement": [],
            "modifiedElement": [],
            "removedElement": [],
            "decisions": [],
        }]
        self.write_assertion()
        report = srac.build_report(self.assertion, [], self.sidecar)
        self.assertEqual("invalid", report["status"])
        self.assertTrue(any("missing-evidence" in error for error in report["validationErrors"]))

    def test_malformed_json_sidecar_is_reported_as_invalid(self):
        self.sidecar.write_text("{not-json", encoding="utf-8")
        report = srac.build_report(None, [], self.sidecar)
        self.assertEqual("invalid", report["status"])
        self.assertTrue(report["validationErrors"])

    def test_sidecar_digest_is_preserved(self):
        report = srac.build_report(self.assertion, [], self.sidecar)
        expected = hashlib.sha256(self.sidecar.read_bytes()).hexdigest()
        self.assertEqual(expected, report["integrity"]["digest"])
