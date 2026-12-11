"""Regression checks: exit 1 findings, 2 technical error, 0 all checks pass."""
import importlib.util
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
try:
    spec = importlib.util.spec_from_file_location("target", root / "app/server.py")
    target = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(target)
    checks = [
            { "id": "SEC-SQL", "passed": target.lookup("' OR 1=1 -- ") == [] },
            {
                    "id": "SEC-XSS", "passed": "<script>" not in target.dispatch(
                    "/echo?q=%3Cscript%3Ealert(1)%3C/script%3E", { }
            )[2]
            },
            {
                    "id": "SEC-NDV", "passed": target.dispatch(
                    "/support/export",
                    { "X-Lab-Support": "LAB_DEMO_SECRET_1234567890ABCDEF" }
            )[0] == 404
            },
    ]
    print(json.dumps({ "checks": checks }, indent=2))
    sys.exit(0 if all(x["passed"] for x in checks) else 1)
except Exception as exc:
    print(json.dumps({ "technical_error": str(exc) }))
    sys.exit(2)
