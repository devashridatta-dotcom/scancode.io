# SPDX-License-Identifier: Apache-2.0
#
# http://nexb.com and https://github.com/aboutcode-org/scancode.io
# The ScanCode.io software is licensed under the Apache License version 2.0.

"""Pure helpers for validating and correlating experimental SRAC sidecars."""

import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from packageurl import PackageURL


SCHEMA_PATH = Path(__file__).with_name("srac.schema.json")


def load_schema():
    """Load the versioned experimental SRAC JSON Schema."""
    with SCHEMA_PATH.open(encoding="utf-8") as stream:
        schema = json.load(stream)
    Draft202012Validator.check_schema(schema)
    return schema


def validate_assertion(assertion):
    """Return validation errors for one SRAC 0.2-draft assertion."""
    validator = Draft202012Validator(load_schema())
    return sorted(validator.iter_errors(assertion), key=lambda error: list(error.absolute_path))


def sha256_file(path):
    """Return the SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def purl_identity(purl):
    """Return a PURL identity without its version."""
    parsed = PackageURL.from_string(purl)
    return PackageURL(
        type=parsed.type,
        namespace=parsed.namespace,
        name=parsed.name,
        qualifiers=parsed.qualifiers,
    ).to_string()


def correlate_assertion(assertion, packages):
    """Correlate by exact normalized PURL and version; never infer a decision."""
    subject = assertion["subject"]
    subject_purl = PackageURL.from_string(subject["purl"])
    expected_version = subject.get("version") or subject_purl.version
    subject_identity = purl_identity(subject["purl"])

    exact = []
    same_component_other_version = []
    for package in packages:
        candidate_purl = getattr(package, "package_url", "") or getattr(package, "purl", "")
        if not candidate_purl:
            continue
        try:
            candidate = PackageURL.from_string(candidate_purl)
        except ValueError:
            continue
        if purl_identity(candidate_purl) != subject_identity:
            continue
        if candidate.version == expected_version:
            exact.append(package)
        else:
            same_component_other_version.append(package)

    if len(exact) == 1:
        package = exact[0]
        return {
            "status": "matched",
            "identifier": "purl+version",
            "matchedPackage": {
                "uuid": str(package.uuid),
                "purl": package.package_url,
                "version": package.version,
            },
        }
    if len(exact) > 1:
        return {"status": "ambiguous", "identifier": "purl+version", "candidateCount": len(exact)}
    if same_component_other_version:
        return {
            "status": "stale",
            "identifier": "purl",
            "candidateVersions": sorted({str(package.version or "") for package in same_component_other_version}),
        }
    return {"status": "unmatched", "identifier": "purl+version"}


def build_report(assertion, packages, sidecar_path, checksum_path=None):
    """Build a stable, audit-oriented report without changing package records."""
    errors = validate_assertion(assertion)
    digest = sha256_file(sidecar_path)
    integrity = {"algorithm": "SHA-256", "digest": digest, "status": "computed"}
    if checksum_path and Path(checksum_path).is_file():
        expected = Path(checksum_path).read_text(encoding="utf-8").strip().split()[0].lower()
        if expected != digest:
            integrity["status"] = "invalid"
            integrity["expectedDigest"] = expected
    if errors:
        return {
            "reportVersion": "1.0",
            "assertionId": assertion.get("assertionId") if isinstance(assertion, dict) else None,
            "status": "invalid",
            "validationErrors": [error.message for error in errors],
            "integrity": integrity,
            "assertion": assertion,
        }

    if integrity["status"] == "invalid":
        status = "invalid"
        correlation = {"status": "not-attempted"}
    else:
        correlation = correlate_assertion(assertion, packages)
        status = correlation["status"]

    return {
        "reportVersion": "1.0",
        "assertionId": assertion["assertionId"],
        "schemaVersion": assertion["schemaVersion"],
        "status": status,
        "correlation": correlation,
        "integrity": integrity,
        "assertion": assertion,
        "decisionAuthority": "external",
        "safetyDecisionModified": False,
    }
