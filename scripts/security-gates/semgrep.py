"""Evaluate SAST independently of the other scanners."""

import sys

from common import Gate, records, require


def evaluate(gate, report, path, severities):
    require(isinstance(report.get("errors"), list), "Missing Semgrep errors field")
    if report["errors"]:
        gate.error(path, "Semgrep reported analysis errors; inspect the raw artifact")
    scanned = report.get("paths", {}).get("scanned")
    require(isinstance(scanned, list) and scanned and all(isinstance(p, str) for p in scanned),
            "No files scanned by Semgrep")
    for finding in records(report.get("results"), "results"):
        extra = finding.get("extra", {})
        severity = extra.get("severity")
        require(severity in {"INFO", "WARNING", "ERROR", "INVENTORY", "EXPERIMENT"}, "Unknown Semgrep severity")
        require(finding.get("check_id") and finding.get("path") in scanned
                and isinstance(finding.get("start", {}).get("line"), int), "Incomplete Semgrep finding")
        if severity in severities:
            gate.finding(path, id=finding["check_id"], severity=severity,
                         location=finding["path"], line=finding["start"]["line"],
                         message=extra.get("message"),
                         reference=extra.get("metadata", {}).get("source"))


def main():
    gate = Gate(sys.argv[1], "sast")
    try:
        severities = gate.policy("GATE_SAST_SEVERITIES", ("INFO", "WARNING", "ERROR", "INVENTORY", "EXPERIMENT"))
        gate.check(f"{gate.app}-sast-scan", f".local/reports/semgrep/{gate.app}.json",
                   lambda report, path: evaluate(gate, report, path, severities))
    except ValueError as error:
        gate.error("configuration", error)
    return gate.finish()


if __name__ == "__main__":
    sys.exit(main())
