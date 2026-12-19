"""Demonstrate release admission without starting or changing any containers."""

import json
import os
import sys
from pathlib import Path

from common import require
from release import DIRECTIONS, READ_ERRORS, current, read_json, read_status, required_jobs, scanner_jobs


def main():
    app = sys.argv[1]
    require(app in ("juice-shop", "webgoat"), "Unknown application")
    output = {"application": app, "pipeline": os.environ.get("CI_PIPELINE_ID"),
              "commit": os.environ.get("CI_COMMIT_SHA"), "demo": True, "status": "denied"}
    try:
        receipt = read_status(f"{app}-release-gate")
        require(receipt["status"] == "success", "Release gate job did not succeed")
        decision = read_json(f".local/reports/release-gates/{app}.json")
        current(decision)
        require(decision.get("application") == app and decision.get("job_id") == receipt["job_id"], "Wrong release gate result")
        require(decision.get("status") == "passed" and decision.get("deploy_allowed") is True, "Release was not allowed")
        require(decision.get("errors") == [], "Invalid release errors field")
        checks = decision.get("checks")
        expected = set(required_jobs(app) + scanner_jobs(app) + [f"{app}-{d}-gate" for d in DIRECTIONS])
        require(isinstance(checks, list) and all(isinstance(c, dict) for c in checks), "Missing release checks")
        require(len(checks) == len(expected) and {c.get("job") for c in checks} == expected
                and all(c.get("status") == "passed" for c in checks), "Incomplete or unsuccessful release checks")
        for check in checks:
            job = check["job"]
            execution = read_status(job, scanner=job.endswith("-scan"))
            require(execution["status"] == "success" and execution["job_id"] == check.get("job_id"),
                    "A required job failed or was retried after the release decision")
        image = read_json("config/targets.json")[app]["image"]
        output.update(status="simulated", release_job_id=receipt["job_id"], image=image)
    except READ_ERRORS as error:
        output["reason"] = str(error)
    directory = Path(".local/reports/deploy")
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{app}.json").write_text(json.dumps(output, indent=2) + "\n")
    print(json.dumps(output, ensure_ascii=True))
    if output["status"] == "simulated":
        print("Demo deploy admitted. No containers were started or changed.")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
