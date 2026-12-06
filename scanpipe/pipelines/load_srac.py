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

import hashlib
import json

from packageurl import PackageURL

from scanpipe.pipelines.load_sbom import LoadSBOM
from scanpipe.pipes import resolve
from scanpipe.pipes import srac


class LoadSRAC(LoadSBOM):
    """
    Load one SBOM and correlate one integrity-protected experimental SRAC sidecar.

    Provide an SPDX or CycloneDX SBOM, one *.srac.json assertion, and its
    *.srac.json.sha256 checksum containing a lowercase SHA-256 digest.
    Results preserve externally authored safety decisions in project output data.
    """

    @classmethod
    def steps(cls):
        return (
            cls.check_srac_inputs,
            *super().steps(),
            cls.write_srac_report,
        )

    def check_srac_inputs(self):
        """Require one clearly identified SRAC input and an empty package inventory."""
        if self.project.discoveredpackages.exists():
            raise ValueError(
                "load_srac requires a new project without imported packages."
            )
        sidecars = sorted(
            path for path in self.project.inputs("*.srac.json") if path.is_file()
        )
        if len(sidecars) != 1:
            raise ValueError("Provide exactly one *.srac.json sidecar.")
        self.srac_path = sidecars[0]

    def get_sbom_inputs(self):
        """Require exactly one recognized SBOM before importing packages."""
        super().get_sbom_inputs()
        if self.manifest_resources.count() != 1:
            raise ValueError("load_srac requires exactly one recognized SBOM.")
        resource = self.manifest_resources.get()
        package_type = resolve.get_default_package_type(resource.location)
        if package_type not in {"spdx", "cyclonedx"}:
            raise ValueError("Expected an SPDX or CycloneDX SBOM.")

    def get_data_from_sboms(self):
        """Snapshot identifiers from imported SBOM records before package assembly."""
        super().get_data_from_sboms()
        self.srac_packages = []
        for package in self.packages:
            if not package.get("type") or not package.get("name"):
                continue
            purl = PackageURL(
                **{
                    field: package.get(field)
                    for field in (
                        "type",
                        "namespace",
                        "name",
                        "version",
                        "qualifiers",
                        "subpath",
                    )
                }
            )
            self.srac_packages.append(
                {
                    "purl": purl.to_string(),
                    "version": purl.version,
                    "sbomReference": package.get("package_uid"),
                    "sha256": package.get("sha256"),
                }
            )

    def write_srac_report(self):
        """Write an audit report, recording rejected correlations as project errors."""
        content = self.srac_path.read_bytes()
        checksum_path = self.srac_path.with_suffix(self.srac_path.suffix + ".sha256")
        try:
            expected_digest = checksum_path.read_text(encoding="ascii").strip()
        except (OSError, UnicodeError):
            expected_digest = ""
        resource = self.manifest_resources.get()
        sbom_digest = hashlib.sha256(resource.location_path.read_bytes()).hexdigest()
        report = srac.build_report(
            content, expected_digest, self.srac_packages, sbom_digest
        )
        output_path = self.project.get_output_file_path("srac-report", "json")
        output_path.write_text(
            json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
        record = report["assertions"][0]
        if record["status"] != "matched":
            self.project.add_error(
                model="load_srac",
                description=f"SRAC correlation status: {record['status']}",
                details={"errors": record["errors"], "report": output_path.name},
            )
