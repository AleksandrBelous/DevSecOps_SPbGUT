"""Evaluate one Trivy direction: Secrets, SCA or Container."""

import json
import os
import sys
from pathlib import Path

from common import Gate, records, require


def evaluate(gate, report, path, scope, target, severities):
    require(report.get("SchemaVersion") == 2, "Unsupported Trivy schema")
    types = ("container_image",) if scope == "image" else ("filesystem", "repository")
    require(report.get("ArtifactType") in types, "Wrong Trivy artifact type")
    expected = target["image"] if scope == "image" else target["source_path"]
    require(report.get("ArtifactName") == expected, "Wrong Trivy target")
    require(not report.get("Errors") and not report.get("Error"), "Trivy reported errors")
    results = records(report.get("Results", []), "Results")
    if gate.direction != "secrets":
        require(results, "Missing package inventory")
        if gate.direction == "sca":
            expected_targets = {"package-lock.json", "frontend/package-lock.json"} if gate.app == "juice-shop" else {"pom.xml"}
            covered = {r.get("Target") for r in results if r.get("Packages")}
            require(expected_targets <= covered, "Incomplete dependency file coverage")
        else:
            classes = {r.get("Class") for r in results if r.get("Packages")}
            require({"os-pkgs", "lang-pkgs"} <= classes, "Missing OS or application packages")
        for result in results:
            for package in records(result.get("Packages", []), "Packages"):
                require(package.get("Name") and package.get("Version")
                        and "${" not in package["Version"], "Unresolved package/version")
    for result in results:
        require(result.get("Target"), "Missing Trivy result target")
        key = "Secrets" if gate.direction == "secrets" else "Vulnerabilities"
        for finding in records(result.get(key, []), key):
            severity = finding.get("Severity")
            require(severity in {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}, "Unknown Trivy severity")
            if gate.direction == "secrets":
                require(result.get("Class") == "secret" and finding.get("RuleID"), "Invalid secret finding")
                # Never copy Match, Code or the secret value into gate output.
                gate.finding(path, id=finding["RuleID"], severity=severity,
                             location=result["Target"], line=finding.get("StartLine"),
                             recommendation="Remove the secret and rotate the credential")
            else:
                require(finding.get("VulnerabilityID") and finding.get("PkgName")
                        and finding.get("InstalledVersion"), "Incomplete vulnerability")
                if severity in severities:
                    gate.finding(path, id=finding["VulnerabilityID"], severity=severity,
                                 location=result["Target"], package=finding["PkgName"],
                                 installed=finding["InstalledVersion"], fixed=finding.get("FixedVersion"),
                                 reference=finding.get("PrimaryURL"))


def main():
    app, direction = sys.argv[1:]
    require(direction in ("secrets", "sca", "container"), "Unknown Trivy direction")
    gate = Gate(app, direction)
    try:
        target = json.loads(Path("config/targets.json").read_text())[app]
        severities = set()
        if direction == "secrets":
            value = os.environ.get("GATE_SECRETS_MAX_FINDINGS", "")
            require(value.isdigit(), "Invalid/missing GATE_SECRETS_MAX_FINDINGS")
            gate.limit = int(value)
            gate.result["policy"]["max_findings"] = gate.limit
            inputs = [(f"{app}-secrets-{scope}-scan", f"{app}-secrets-{scope}.json", scope)
                      for scope in ("source", "image")]
        else:
            severities = gate.policy(f"GATE_{direction.upper()}_SEVERITIES", ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"))
            suffix = "image" if direction == "container" else "lockfiles" if app == "juice-shop" else "dependencies"
            inputs = [(f"{app}-{direction}-scan", f"{app}-{suffix}.json", "image" if direction == "container" else "source")]
        for job, filename, scope in inputs:
            gate.check(job, f".local/reports/trivy/{filename}",
                       lambda report, path: evaluate(gate, report, path, scope, target, severities))
    except (OSError, ValueError, KeyError, TypeError) as error:
        gate.error("configuration", error)
    return gate.finish()


if __name__ == "__main__":
    sys.exit(main())
