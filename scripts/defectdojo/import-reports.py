"""Reimport native scanner artifacts into the configured DefectDojo Tests."""

import json
import os
import sys
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path


def api(endpoint, body=None, content_type=None):
    headers = { "Authorization": "Token " + os.environ["DOJO_API_TOKEN"] }
    if content_type:
        headers["Content-Type"] = content_type
    request = urllib.request.Request(
            os.environ["DOJO_URL"].rstrip("/") + "/api/v2/" + endpoint,
            data=body, headers=headers,
    )
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        # Do not print request headers, tokens or server response bodies.
        raise RuntimeError(f"DefectDojo {endpoint}: HTTP {error.code}") from None


def validate_report(path, scan_type, report_kind=None):
    if scan_type == "ZAP Scan":
        root = ET.parse(path).getroot()
        if root.tag != "OWASPZAPReport" or root.find("site") is None:
            raise ValueError(f"Not a ZAP report: {path}")
        return len(root.findall(".//alertitem"))
    report = json.loads(path.read_text())
    if not isinstance(report, dict):
        raise ValueError(f"Invalid report object: {path}")
    if scan_type == "Semgrep JSON Report":
        if not isinstance(report.get("results"), list) or report.get("errors"):
            raise ValueError(f"Invalid/incomplete Semgrep report: {path}")
        if not report.get("paths", { }).get("scanned"):
            raise ValueError(f"No files scanned by Semgrep: {path}")
        return len(report["results"])
    if report_kind == "secrets":
        # Trivy 0.77 omits Results entirely when a secret-only scan is clean.
        # Successful scanner jobs are required by CI before this import runs.
        # A Git checkout is reported as repository, a plain copy as filesystem.
        if (report.get("SchemaVersion") != 2 or not report.get("ArtifactName")
                or report.get("ArtifactType") not in ("filesystem", "repository", "container_image")):
            raise ValueError(f"Invalid Trivy secret report: {path}")
        results = report.get("Results", [])
        if not isinstance(results, list):
            raise ValueError(f"Invalid Trivy secret results: {path}")
        for result in results:
            # Secret-only output can also contain package inventory sections.
            if (not isinstance(result, dict) or not result.get("Target")
                    or not isinstance(result.get("Secrets", []), list)
                    or (result.get("Secrets") and result.get("Class") != "secret")
                    or result.get("Vulnerabilities")):
                raise ValueError(f"Unexpected content in Trivy secret report: {path}")
        return sum(len(result.get("Secrets", [])) for result in results)
    if not isinstance(report.get("Results"), list) or not report["Results"]:
        raise ValueError(f"No Trivy scan results: {path}")
    return sum(
            len(result.get(kind) or [])
            for result in report["Results"]
            for kind in ("Vulnerabilities", "Secrets")
    )


def multipart(fields, path):
    boundary = uuid.uuid4().hex
    parts = []
    for name, value in fields.items():
        parts.append(
                f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    mime = "application/xml" if path.suffix == ".xml" else "application/json"
    parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{path.name}"\r\nContent-Type: {mime}\r\n\r\n'.encode()
    )
    parts.extend([path.read_bytes(), f"\r\n--{boundary}--\r\n".encode()])
    return b"".join(parts), "multipart/form-data; boundary=" + boundary


def main():
    required = [
            "DOJO_URL", "DOJO_API_TOKEN", "CI_PIPELINE_ID", "CI_COMMIT_SHA",
            "CI_COMMIT_REF_NAME", "CI_PIPELINE_CREATED_AT", "CI_PROJECT_URL"
    ]
    for name in required:
        if not os.environ.get(name):
            raise ValueError(f"Missing environment variable: {name}")
    reports = json.loads(Path("config/defectdojo.json").read_text())
    targets = json.loads(Path("config/targets.json").read_text())
    report_dir = Path(".local/reports")
    output = report_dir / "defectdojo/import-results.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    results = {
            "pipeline": os.environ["CI_PIPELINE_ID"],
            "commit": os.environ["CI_COMMIT_SHA"], "imports": []
    }
    output.write_text(json.dumps(results, indent=2) + "\n")

    # Check ALL artifacts and destinations before the first write to Dojo.
    for item in reports:
        item["findings"] = validate_report(
                report_dir / item["report"], item["scan_type"], item.get("report_kind")
                )
    for item in reports:
        test = api(f'tests/{item["test"]}/')
        engagement = api(f'engagements/{item["engagement"]}/')
        product = api(f'products/{engagement["product"]}/')
        scan_type = api(f'test_types/{test["test_type"]}/')
        if (test["engagement"] != item["engagement"] or test["title"] != item["title"]
                or product["name"] != item["product"] or scan_type["name"] != item[
                    "scan_type"]):
            raise ValueError(
                    f'Wrong destination for {item["report"]}; check config/defectdojo.json'
            )

    for item in reports:
        fields = {
                "test": item["test"], "scan_type": item["scan_type"],
                "scan_date": os.environ["CI_PIPELINE_CREATED_AT"][:10],
                "minimum_severity": "Info", "active": "true", "verified": "false",
                "close_old_findings": "false",
                "close_old_findings_product_scope": "false",
                "do_not_reactivate": "true", "auto_create_context": "false",
                "push_to_jira": "false", "deduplication_execution_mode": "sync",
                "version": targets[item["target"]]["version"],
                "build_id": os.environ["CI_PIPELINE_ID"],
                "commit_hash": os.environ["CI_COMMIT_SHA"],
                "branch_tag": os.environ["CI_COMMIT_REF_NAME"],
                "source_code_management_uri": os.environ[
                                                  "CI_PROJECT_URL"] + "/-/tree/" +
                                              os.environ["CI_COMMIT_SHA"],
        }
        body, content_type = multipart(fields, report_dir / item["report"])
        response = api("reimport-scan/", body, content_type)
        if response.get("test_id") != item["test"]:
            raise RuntimeError(f'Unexpected Test in response for {item["report"]}')
        results["imports"].append(
                {
                        "report": item["report"], "input_findings": item["findings"],
                        "test": item["test"],
                        "test_import_id": response.get("test_import_id"),
                        "statistics": response.get("statistics"),
                }
        )
        output.write_text(json.dumps(results, indent=2) + "\n")
        print(
                f'REIMPORT OK: {item["report"]} -> Test {item["test"]} ({item["findings"]} input findings)',
                flush=True
        )
    print(f"Imported {len(reports)}/{len(reports)} reports; receipt: {output}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError, KeyError, ET.ParseError) as error:
        print(f"Import failed: {error}", file=sys.stderr)
        sys.exit(1)
