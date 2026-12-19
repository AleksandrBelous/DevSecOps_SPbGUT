"""Summarize completed gates and required jobs; never evaluate scanner findings."""

import json
import os
import sys
from pathlib import Path

from common import require


DIRECTIONS = ("secrets", "sast", "sca", "container", "dast")
READ_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError)


def scanner_jobs(app, direction=None):
    kinds = ("secrets-source", "secrets-image", "sast", "sca", "container", "dast")
    if direction:
        kinds = ("secrets-source", "secrets-image") if direction == "secrets" else (direction,)
    return [f"{app}-{kind}-scan" for kind in kinds]


def required_jobs(app):
    return ["smoke-test"] + (["juice-shop-sbom"] if app == "juice-shop" else [])


def read_json(path):
    data = json.loads(Path(path).read_text())
    require(isinstance(data, dict), f"{path}: expected an object")
    return data


def current(data):
    for key, variable in (("pipeline", "CI_PIPELINE_ID"), ("commit", "CI_COMMIT_SHA")):
        require(os.environ.get(variable) and data.get(key) == os.environ[variable],
                f"Missing or stale {key}")


def read_status(job, scanner=False):
    directory = "scan-status" if scanner else "job-status"
    data = read_json(f".local/reports/{directory}/{job}.json")
    current(data)
    require(data.get("job") == job, "Wrong job in status artifact")
    require(isinstance(data.get("job_id"), str) and data["job_id"].isdigit(), "Missing job ID")
    require(data.get("status") in ("success", "failed", "canceled", "skipped"), "Unconfirmed job status")
    return data


def gate_result(app, direction, receipt, scanners):
    path = f".local/reports/security-gates/{app}-{direction}.json"
    data = read_json(path)
    current(data)
    require(data.get("application") == app and data.get("direction") == direction, "Wrong gate result")
    require(data.get("job_id") == receipt["job_id"], "Gate result belongs to another attempt")
    status = data.get("status")
    require(status in ("passed", "blocked", "error"), "Unknown gate result")
    expected_job_status = "success" if status == "passed" else "failed"
    require(receipt["status"] == expected_job_status, "Gate job status contradicts its result")
    count = data.get("blocking_findings")
    require(type(count) is int and count >= 0, "Missing finding count")
    require(isinstance(data.get("findings"), list) and len(data["findings"]) == count, "Incomplete gate result")
    require(isinstance(data.get("errors"), list), "Missing gate errors field")
    require(bool(data["errors"]) == (status == "error"), "Gate status contradicts its errors")
    inputs = data.get("inputs")
    require(isinstance(inputs, list) and all(isinstance(i, dict) for i in inputs), "Missing gate inputs")
    expected = scanner_jobs(app, direction)
    require(len(inputs) == len(expected) and {i.get("job") for i in inputs} == set(expected), "Incomplete gate input coverage")
    for source in inputs:
        require(source.get("job_id") == scanners[source["job"]]["job_id"], "Gate evaluated another scanner attempt")
    return status, count, path


def main():
    app = sys.argv[1]
    require(app in ("juice-shop", "webgoat"), "Unknown application")
    result = {
        "application": app, "pipeline": os.environ.get("CI_PIPELINE_ID"),
        "commit": os.environ.get("CI_COMMIT_SHA"), "job_id": os.environ.get("CI_JOB_ID"),
        "checks": [], "errors": [], "status": "error", "deploy_allowed": False,
    }
    try:
        current(result)
        require(isinstance(result["job_id"], str) and result["job_id"].isdigit(), "Missing release job ID")
    except READ_ERRORS as error:
        result["errors"].append(str(error))
    scanners = {}
    for job in required_jobs(app) + scanner_jobs(app):
        row = {"job": job, "kind": "required", "status": "error"}
        try:
            receipt = read_status(job, scanner=job.endswith("-scan"))
            row["job_id"] = receipt["job_id"]
            if job.endswith("-scan"):
                scanners[job] = receipt
            require(receipt["status"] == "success", f"Required job status: {receipt['status']}")
            row["status"] = "passed"
        except READ_ERRORS as error:
            row["reason"] = str(error)
        result["checks"].append(row)
    for direction in DIRECTIONS:
        job = f"{app}-{direction}-gate"
        row = {"job": job, "kind": "gate", "status": "error"}
        try:
            receipt = read_status(job)
            row["job_id"] = receipt["job_id"]
            status, count, path = gate_result(app, direction, receipt, scanners)
            row.update(status=status, blocking_findings=count, report=path)
            if os.environ.get("CI_PROJECT_URL"):
                row["artifact_url"] = f"{os.environ['CI_PROJECT_URL']}/-/jobs/{receipt['job_id']}/artifacts/file/{path}"
            if status != "passed":
                row["reason"] = "Blocking findings" if status == "blocked" else "Gate reported technical errors"
        except READ_ERRORS as error:
            row["reason"] = str(error)
        result["checks"].append(row)
    states = {row["status"] for row in result["checks"]}
    result["status"] = "error" if result["errors"] or "error" in states else "blocked" if "blocked" in states else "passed"
    result["deploy_allowed"] = result["status"] == "passed"
    directory = Path(".local/reports/release-gates")
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{app}.json"
    path.write_text(json.dumps(result, indent=2, ensure_ascii=True) + "\n")
    print("CHECK | RESULT | BLOCKING FINDINGS | REASON")
    for error in result["errors"]:
        print("ERROR " + json.dumps(error, ensure_ascii=True))
    for row in result["checks"]:
        # Escape report-sourced text to keep log output unambiguous.
        print(f"{row['job']} | {row['status']} | {row.get('blocking_findings', '-')} | "
              + json.dumps(row.get("reason", ""), ensure_ascii=True))
        if row.get("artifact_url"):
            print("  " + row["artifact_url"])
    print(f"{app}: {result['status']}; deploy {'ALLOWED' if result['deploy_allowed'] else 'DENIED'}; result: {path}")
    return {"passed": 0, "blocked": 1, "error": 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
