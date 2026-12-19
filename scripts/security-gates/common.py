"""Shared I/O for independent gates; no scanner-specific policy here."""

import json
import os
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def records(value, field):
    require(isinstance(value, list), f"{field}: expected a list")
    require(all(isinstance(row, dict) for row in value), f"{field}: invalid record")
    return value


class Gate:
    def __init__(self, app, direction):
        require(app in ("juice-shop", "webgoat"), "Unknown application")
        self.app = app
        self.direction = direction
        self.result = {
            "application": app, "direction": direction,
            "job_id": os.environ.get("CI_JOB_ID"),
            "pipeline": os.environ.get("CI_PIPELINE_ID"),
            "commit": os.environ.get("CI_COMMIT_SHA"),
            "policy": {}, "inputs": [], "errors": [], "findings": [],
        }
        self.limit = 0

    def policy(self, variable, allowed):
        values = set(os.environ.get(variable, "").split(","))
        require(values and values <= set(allowed), f"Invalid/missing {variable}")
        self.result["policy"][variable] = sorted(values)
        return values

    def read(self, path):
        data = json.loads(Path(path).read_text())
        require(isinstance(data, dict), f"{path}: expected an object")
        return data

    def check(self, job, path, evaluate):
        source = {"job": job, "report": path}
        self.result["inputs"].append(source)
        try:
            require(self.result["pipeline"] and self.result["commit"], "Missing CI identity")
            status = self.read(f".local/reports/scan-status/{job}.json")
            require(status.get("job") == job, "Wrong scanner job")
            job_id = status.get("job_id", "")
            require(isinstance(job_id, str) and job_id.isdigit(), "Missing scanner job ID")
            source["job_id"] = job_id
            if os.environ.get("CI_PROJECT_URL"):
                source["artifact_url"] = f"{os.environ['CI_PROJECT_URL']}/-/jobs/{job_id}/artifacts/file/{path}"
            require(status.get("pipeline") == self.result["pipeline"]
                    and status.get("commit") == self.result["commit"], "Stale scanner result")
            require(status.get("status") == "success", "Scanner did not complete successfully")
        except (OSError, ValueError, TypeError) as error:
            self.error(job, error)
        # Still evaluate available findings, even if the scanner failed.
        try:
            evaluate(self.read(path), path)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
            self.error(path, error)

    def error(self, source, error):
        self.result["errors"].append({"source": source, "reason": str(error)})

    def finding(self, path, **fields):
        self.result["findings"].append({"report": path, **fields})

    def finish(self):
        findings = self.result["findings"]
        status = "error" if self.result["errors"] else "blocked" if len(findings) > self.limit else "passed"
        self.result.update(status=status, blocking_findings=len(findings))
        directory = Path(".local/reports/security-gates")
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{self.app}-{self.direction}.json"
        path.write_text(json.dumps(self.result, indent=2, ensure_ascii=True) + "\n")
        # JSON escaping also prevents report text from injecting terminal controls.
        for source in self.result["inputs"]:
            print("INPUT " + json.dumps(source, ensure_ascii=True))
        for error in self.result["errors"]:
            print("ERROR " + json.dumps(error, ensure_ascii=True))
        for finding in findings:
            print("FINDING " + json.dumps(finding, ensure_ascii=True))
        print(f"{self.app}/{self.direction}: {status}; {len(findings)} blocking findings; "
              f"{len(self.result['errors'])} errors; result: {path}")
        return {"passed": 0, "blocked": 1, "error": 2}[status]
