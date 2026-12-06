# SPDX-License-Identifier: Apache-2.0
#
# http://nexb.com and https://github.com/aboutcode-org/scancode.io
# The ScanCode.io software is licensed under the Apache License version 2.0.

"""Load and correlate an experimental SRAC sidecar with project SBOM packages."""

import json

from scanpipe.pipelines import Pipeline
from scanpipe.pipes import srac


class LoadSRAC(Pipeline):
    """
    Validate and correlate one SRAC 0.2-draft sidecar with packages already imported
    into the project by the load_sbom pipeline.

    This pipeline preserves external assertions as data. It does not create,
    approve, modify, or infer safety decisions.
    """

    @classmethod
    def steps(cls):
        return (cls.correlate_srac_sidecar,)

    def correlate_srac_sidecar(self):
        """Validate one sidecar and write a deterministic correlation report."""
        sidecars = sorted(self.project.inputs("**/*.srac.json"))
        if len(sidecars) != 1:
            raise ValueError(
                f"Expected exactly one *.srac.json sidecar in project inputs; found {len(sidecars)}."
            )

        sidecar_path = sidecars[0]
        checksum_path = sidecar_path.with_name(sidecar_path.name + ".sha256")
        packages = list(self.project.discoveredpackages.all())
        try:
            with sidecar_path.open(encoding="utf-8") as stream:
                assertion = json.load(stream)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            report = srac.build_report(
                assertion=None,
                packages=packages,
                sidecar_path=sidecar_path,
                checksum_path=checksum_path if checksum_path.is_file() else None,
            )
            report["validationErrors"] = [f"Malformed JSON sidecar: {error}"]
        else:
            report = srac.build_report(
                assertion=assertion,
                packages=packages,
                sidecar_path=sidecar_path,
                checksum_path=checksum_path if checksum_path.is_file() else None,
            )

        output_path = self.project.get_output_file_path("srac-report", "json")
        with output_path.open("w", encoding="utf-8", newline="\n") as stream:
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")

        self.log(f"SRAC correlation report written to {output_path.name}")
        if report["status"] in {"invalid", "unmatched", "ambiguous", "stale"}:
            self.log(f"SRAC correlation did not produce a unique current package match: {report['status']}")
