SRAC sidecar correlation
=========================

The optional ``load_srac`` pipeline validates and correlates one experimental
SRAC 0.2-draft JSON sidecar with packages already imported into a project by
``load_sbom``. Run ``load_sbom`` first, then run ``load_srac`` on the
same project.

Input
-----

Provide exactly one ``*.srac.json`` file among the project inputs. The
pipeline uses the draft profile schema from the Eclipse S-CORE reference
integration proof of concept. That profile is experimental and is not an
approved S-CORE specification.

An optional detached checksum may be supplied next to the sidecar using the
filename ``<sidecar-name>.sha256``, containing a lowercase SHA-256 digest
followed by optional filename text. A mismatch is reported as invalid. When
no checksum file is supplied, the report records the computed digest as
``computed``, not as independently verified.

Correlation and output
----------------------

The pipeline matches the subject PURL and version against project packages.
A single exact match is ``matched`; multiple exact matches are ``ambiguous`;
a matching PURL at another version is ``stale`; and no candidate is
``unmatched`. Invalid schema or checksum data is ``invalid`. The report
records the identifier used, the original assertion, and its SHA-256 digest.

The report is written to the project's output directory as
``srac-report-<timestamp>.json``. Assertion data is preserved verbatim.
ScanCode.io does not infer, assign, approve, or change safety relevance,
classification, impact, or review state. The ``decisionAuthority`` field
remains ``external`.

This initial integration intentionally does not retrieve external evidence
URIs or modify SPDX/CycloneDX documents. The checksum file is a detached
integrity input; it is not a cryptographic signature or proof of approval.
