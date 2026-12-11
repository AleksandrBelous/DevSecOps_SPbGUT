#!/bin/sh
set -eu

project_dir="${CI_PROJECT_DIR:-$PWD}"
cd "$project_dir"
report="$project_dir/.local/reports/semgrep/webgoat.json"
mkdir -p "$(dirname "$report")"

cd "$project_dir/apps/webgoat"
semgrep scan \
  --config "$project_dir/rules/semgrep/java.yml" \
  --oss-only \
  --metrics off \
  --disable-version-check \
  --no-rewrite-rule-ids \
  --strict \
  --json --output "$report" src/main/java

python - "$report" <<'PY'
import json
import sys
from pathlib import Path

with open(sys.argv[1]) as source:
    report = json.load(source)
scanned = set(report.get("paths", {}).get("scanned", []))
expected = {str(path) for path in Path("src/main/java").rglob("*.java")}
missing = expected - scanned
if not expected or missing or report.get("errors"):
    for path in sorted(missing):
        print(f"Not scanned: {path}", file=sys.stderr)
    raise SystemExit("SAST incomplete: missing Java files or analysis errors; inspect JSON")
print(f"SAST OK: {len(expected)} Java files scanned, {len(report['results'])} findings, 0 errors")
PY
