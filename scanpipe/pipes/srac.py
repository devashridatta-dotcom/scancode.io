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
import re
from collections import Counter
from copy import deepcopy
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema import FormatChecker
from packageurl import PackageURL

SCHEMA_PATH = Path(__file__).with_name("schemas") / "srac-0.2-draft.schema.json"
CLASSIFICATION_LEVELS = {
    "QM": "qm",
    "ASIL-A": "asilA",
    "ASIL-B": "asilB",
    "ASIL-C": "asilC",
    "ASIL-D": "asilD",
    "not-assigned": "noAssertion",
}


def load_json(content):
    """Read strict JSON, rejecting duplicate keys and non-finite numbers."""

    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON key: {key}")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError(f"Invalid JSON constant: {value}")

    return json.loads(
        content, object_pairs_hook=object_pairs, parse_constant=reject_constant
    )


def walk_mappings(value):
    """Yield nested JSON objects for local identifier validation."""
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from walk_mappings(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk_mappings(child)


def reference_errors(assertion):
    """Check uniqueness and resolution of identifiers within an assertion."""
    definitions = [assertion["assertionId"]]
    definitions.extend(item["id"] for item in walk_mappings(assertion) if "id" in item)
    reference_fields = {
        "impactedElement",
        "addedElement",
        "modifiedElement",
        "removedElement",
        "appliesTo",
        "verifies",
        "evidence",
        "rootElement",
    }
    references = {
        identifier
        for item in walk_mappings(assertion.get("impactAnalysis", []))
        for key, value in item.items()
        if key in reference_fields and isinstance(value, list)
        for identifier in value
        if isinstance(identifier, str)
    }
    counts = Counter(definitions)
    errors = [
        f"Duplicate assertion element: {identifier}"
        for identifier, count in counts.items()
        if count > 1
    ]
    errors.extend(
        f"Unresolved assertion element: {identifier}"
        for identifier in references - set(definitions)
    )
    return sorted(errors)


def validate_assertion(assertion):
    """Validate the pinned experimental schema and local reference semantics."""
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(
        f"{'/'.join(map(str, error.absolute_path))}: {error.message}"
        for error in validator.iter_errors(assertion)
    )
    if errors:
        return errors
    errors.extend(reference_errors(assertion))
    expected_level = CLASSIFICATION_LEVELS[
        assertion["safetyRelevance"]["classification"]
    ]
    for analysis in assertion.get("impactAnalysis", []):
        level = analysis.get("safetyIntegrityLevel")
        if level is not None and level != expected_level:
            errors.append(
                "Impact analysis safety integrity level conflicts with classification."
            )
    subject = assertion["subject"]
    try:
        purl = PackageURL.from_string(subject["purl"])
        if purl.version and purl.version != subject["version"]:
            errors.append("Subject PURL version conflicts with subject version.")
        if subject["version"].strip().lower() in {"unknown", "noassertion", "*"}:
            errors.append("A concrete subject version is required.")
    except ValueError as error:
        errors.append(f"Invalid subject PURL: {error}")
    return sorted(errors)


def purl_identity(purl):
    """Return full normalized package identity excluding only its version."""
    return (
        purl.type,
        purl.namespace,
        purl.name,
        tuple(sorted((purl.qualifiers or {}).items())),
        purl.subpath,
    )


def correlate(assertion, packages):
    """Require exact PURL identity and version, retaining duplicate candidates."""
    subject = assertion["subject"]
    expected = PackageURL.from_string(subject["purl"])
    candidates = []
    for package in packages:
        try:
            candidate = PackageURL.from_string(package["purl"])
        except (KeyError, ValueError):
            continue
        if purl_identity(candidate) == purl_identity(expected):
            candidates.append(package)
    matches = [
        package
        for package in candidates
        if package.get("version") == subject["version"]
        and PackageURL.from_string(package["purl"]).version == subject["version"]
    ]
    if assertion["assertion"]["status"] in {"superseded", "withdrawn"}:
        return "stale", [], "Assertion is superseded or withdrawn."
    if len(matches) > 1:
        return "ambiguous", [], "Multiple SBOM packages have the asserted identity."
    if matches:
        return "matched", matches, "Exact PURL identity and version."
    if candidates:
        return (
            "stale",
            [],
            "Package identity exists with a different or missing version.",
        )
    return "unmatched", [], "No package has the asserted PURL identity."


def build_report(content, expected_digest, packages, sbom_digest):
    """Build a deterministic audit report without modifying any safety decision."""
    digest = hashlib.sha256(content).hexdigest()
    record = {
        "assertion": None,
        "assertionContentBase64": base64.b64encode(content).decode("ascii"),
        "assertionSha256": digest,
        "expectedSha256": expected_digest,
        "status": "invalid",
        "matches": [],
        "errors": [],
    }
    try:
        record["assertion"] = load_json(content)
    except (ValueError, UnicodeError) as error:
        record["errors"].append(f"Malformed SRAC JSON: {error}")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        record["errors"].append("Expected one lowercase SHA-256 digest.")
    elif digest != expected_digest:
        record["errors"].append("SRAC sidecar SHA-256 mismatch.")
    if not any(error.startswith("Malformed SRAC JSON:") for error in record["errors"]):
        record["errors"].extend(validate_assertion(record["assertion"]))
    if not record["errors"]:
        status, matches, reason = correlate(record["assertion"], packages)
        record.update(
            status=status,
            matches=sorted(
                deepcopy(matches), key=lambda item: json.dumps(item, sort_keys=True)
            ),
            reason=reason,
            matchIdentifiers=["purl", "version"] if matches else [],
        )
    return {
        "profile": "SRAC 0.2-draft",
        "sbomSha256": sbom_digest,
        "assertions": [record],
    }
