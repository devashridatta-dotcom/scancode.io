# SPDX-License-Identifier: Apache-2.0
#
# http://nexb.com and https://github.com/aboutcode-org/scancode.io
# The ScanCode.io software is licensed under the Apache License version 2.0.
# Data generated with ScanCode.io is provided as-is without warranties.
# ScanCode is a trademark of nexB Inc.
#
# You may not use this software except in compliance with the License.
# You may obtain a copy of the License at: http://apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software distributed
# under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
# CONDITIONS OF ANY KIND, either express or implied. See the License for the
# specific language governing permissions and limitations under the License.
#
# Data Generated with ScanCode.io is provided on an "AS IS" BASIS, WITHOUT WARRANTIES
# OR CONDITIONS OF ANY KIND, either express or implied. No content created from
# ScanCode.io should be considered or used as legal advice. Consult an Attorney
# for any legal advice.
#
# ScanCode.io is a free software code scanning tool from nexB Inc. and others.
# Visit https://github.com/aboutcode-org/scancode.io for support and download.

import base64
import hashlib
import json
from copy import deepcopy
from pathlib import Path

from django.test import SimpleTestCase
from django.test import TestCase

from scanpipe.pipes import srac
from scanpipe.tests import make_project

DATA = Path(__file__).parent / "data" / "srac"


class SRACReportTest(SimpleTestCase):
    def setUp(self):
        self.content = (DATA / "synthetic.srac.json").read_bytes()
        self.assertion = json.loads(self.content)
        self.packages = [
            {
                "purl": self.assertion["subject"]["purl"],
                "version": "1.0.0",
                "sbomReference": "synthetic-brake-monitor",
                "sha256": None,
            }
        ]

    def report(self, assertion=None, packages=None):
        content = self.content
        if assertion is not None:
            content = json.dumps(assertion).encode()
        return srac.build_report(
            content,
            hashlib.sha256(content).hexdigest(),
            self.packages if packages is None else packages,
            "a" * 64,
        )["assertions"][0]

    def test_preserves_original_bytes_and_authored_decisions(self):
        original = deepcopy(self.assertion)
        record = self.report()
        self.assertEqual("matched", record["status"])
        self.assertEqual(original, record["assertion"])
        self.assertEqual(
            self.content, base64.b64decode(record["assertionContentBase64"])
        )
        self.assertEqual(["purl", "version"], record["matchIdentifiers"])
        self.assertEqual(self.packages, record["matches"])
        self.assertEqual(original, self.assertion)

    def test_rejects_missing_and_mismatching_integrity(self):
        for digest in ("", "bad", "b" * 64):
            with self.subTest(digest=digest):
                report = srac.build_report(
                    self.content, digest, self.packages, "a" * 64
                )
                record = report["assertions"][0]
                self.assertEqual("invalid", record["status"])
                self.assertEqual([], record["matches"])
                self.assertEqual(self.assertion, record["assertion"])

    def test_rejects_malformed_and_non_object_json(self):
        for content in (b"{", b"null", b"[]", b"1", b"\xff", b'{"a":1,"a":2}', b"NaN"):
            with self.subTest(content=content):
                report = srac.build_report(
                    content,
                    hashlib.sha256(content).hexdigest(),
                    self.packages,
                    "a" * 64,
                )
                self.assertEqual("invalid", report["assertions"][0]["status"])

    def test_schema_validation(self):
        for key, value in (
            ("schemaVersion", "future"),
            ("evidence", []),
            ("subject", {}),
            ("assertion", {"status": "approved"}),
        ):
            assertion = deepcopy(self.assertion)
            assertion[key] = value
            with self.subTest(key=key):
                self.assertEqual("invalid", self.report(assertion)["status"])

    def test_broken_and_duplicate_internal_references(self):
        assertion = deepcopy(self.assertion)
        analysis = assertion["impactAnalysis"][0]
        analysis["decisions"][0]["appliesTo"].append("missing-requirement")
        self.assertEqual("invalid", self.report(assertion)["status"])
        assertion = deepcopy(self.assertion)
        assertion["evidence"][1]["id"] = assertion["evidence"][0]["id"]
        self.assertEqual("invalid", self.report(assertion)["status"])

    def test_rejects_conflicting_versions_and_safety_levels(self):
        assertion = deepcopy(self.assertion)
        assertion["subject"]["version"] = "2.0.0"
        self.assertEqual("invalid", self.report(assertion)["status"])
        assertion = deepcopy(self.assertion)
        assertion["impactAnalysis"][0]["safetyIntegrityLevel"] = "asilD"
        self.assertEqual("invalid", self.report(assertion)["status"])

    def test_rejects_unknown_version(self):
        assertion = deepcopy(self.assertion)
        assertion["subject"]["version"] = "unknown"
        assertion["subject"]["purl"] = "pkg:generic/synthetic-brake-monitor@unknown"
        self.assertEqual("invalid", self.report(assertion)["status"])

    def test_unmatched_and_ambiguous(self):
        self.assertEqual("unmatched", self.report(packages=[])["status"])
        duplicate = deepcopy(self.packages[0])
        duplicate["sbomReference"] = "second-component"
        record = self.report(packages=[*self.packages, duplicate])
        self.assertEqual("ambiguous", record["status"])
        self.assertEqual([], record["matches"])

    def test_stale_version_and_withdrawn_assertions(self):
        package = deepcopy(self.packages[0])
        package.update(
            purl="pkg:generic/synthetic-brake-monitor@2.0.0", version="2.0.0"
        )
        self.assertEqual("stale", self.report(packages=[package])["status"])
        for status in ("superseded", "withdrawn"):
            assertion = deepcopy(self.assertion)
            assertion["assertion"]["status"] = status
            with self.subTest(status=status):
                record = self.report(assertion)
                self.assertEqual("stale", record["status"])
                self.assertEqual([], record["matches"])

    def test_no_fallback_drops_qualifiers_or_subpaths(self):
        for suffix in ("?arch=arm64", "#different-component"):
            assertion = deepcopy(self.assertion)
            assertion["subject"]["purl"] += suffix
            with self.subTest(suffix=suffix):
                self.assertEqual("unmatched", self.report(assertion)["status"])

    def test_versionless_purl_requires_exact_subject_version(self):
        assertion = deepcopy(self.assertion)
        assertion["subject"]["purl"] = "pkg:generic/synthetic-brake-monitor"
        self.assertEqual("matched", self.report(assertion)["status"])

    def test_invalid_dates(self):
        assertion = deepcopy(self.assertion)
        assertion["assertion"]["created"] = "yesterday"
        self.assertEqual("invalid", self.report(assertion)["status"])

    def test_invalid_evidence_uri(self):
        assertion = deepcopy(self.assertion)
        assertion["evidence"][0]["uri"] = "not a URI"
        self.assertEqual("invalid", self.report(assertion)["status"])

    def test_deterministic_and_does_not_mutate_inputs(self):
        before = deepcopy(self.packages)
        first = self.report()
        self.assertEqual(first, self.report())
        self.assertEqual(before, self.packages)


class LoadSRACTest(TestCase):
    def make_pipeline(self, sbom="synthetic.cdx.json", content=None, checksum=True):
        project = make_project()
        project.copy_input_from(DATA / sbom)
        content = (
            content
            if content is not None
            else (DATA / "synthetic.srac.json").read_bytes()
        )
        path = project.input_path / "synthetic.srac.json"
        path.write_bytes(content)
        if checksum:
            path.with_suffix(".json.sha256").write_text(
                hashlib.sha256(content).hexdigest() + "\n", encoding="ascii"
            )
        run = project.add_pipeline("load_srac")
        return project, run.make_pipeline_instance()

    def test_pipeline_imports_sbom_and_preserves_safety_data_in_report(self):
        for sbom in ("synthetic.cdx.json", "synthetic.spdx.json"):
            with self.subTest(sbom=sbom):
                project, pipeline = self.make_pipeline(sbom)
                exitcode, out = pipeline.execute()
                self.assertEqual(0, exitcode, msg=out)
                self.assertEqual(1, project.discoveredpackages.count())
                report_path = project.get_latest_output("srac-report")
                report = json.loads(report_path.read_text(encoding="utf-8"))
                record = report["assertions"][0]
                self.assertEqual("matched", record["status"])
                self.assertTrue(record["matches"][0]["sbomReference"])
                self.assertEqual(
                    hashlib.sha256((DATA / sbom).read_bytes()).hexdigest(),
                    report["sbomSha256"],
                )
                package = project.discoveredpackages.get()
                self.assertNotIn("safetyRelevance", package.extra_data)

    def test_pipeline_writes_invalid_report(self):
        for content in (b"{", b"null"):
            with self.subTest(content=content):
                project, pipeline = self.make_pipeline(content=content)
                pipeline.execute()
                report = json.loads(
                    project.get_latest_output("srac-report").read_text(encoding="utf-8")
                )
                self.assertEqual("invalid", report["assertions"][0]["status"])
                self.assertTrue(
                    project.projectmessages.filter(model="load_srac").exists()
                )

    def test_missing_checksum_fails_closed(self):
        project, pipeline = self.make_pipeline(checksum=False)
        pipeline.execute()
        report = json.loads(
            project.get_latest_output("srac-report").read_text(encoding="utf-8")
        )
        self.assertEqual("invalid", report["assertions"][0]["status"])

    def test_multiple_sidecars_are_rejected(self):
        project, pipeline = self.make_pipeline()
        (project.input_path / "second.srac.json").write_bytes(
            (DATA / "synthetic.srac.json").read_bytes()
        )
        with self.assertRaisesMessage(ValueError, "exactly one"):
            pipeline.check_srac_inputs()

    def test_multiple_sboms_are_rejected_before_import(self):
        project, pipeline = self.make_pipeline()
        project.copy_input_from(DATA / "synthetic.spdx.json")
        exitcode, out = pipeline.execute()
        self.assertNotEqual(0, exitcode, msg=out)
        self.assertEqual(0, project.discoveredpackages.count())
