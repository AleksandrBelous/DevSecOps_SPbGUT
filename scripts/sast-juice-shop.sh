#!/bin/sh
set -eu

project_dir="${CI_PROJECT_DIR:-$PWD}"
cd "$project_dir"
report="$project_dir/.local/reports/semgrep/juice-shop.json"
mkdir -p "$(dirname "$report")"

cd "$project_dir/apps/juice-shop"
semgrep scan \
  --config "$project_dir/rules/semgrep/javascript.yml" \
  --oss-only \
  --metrics off \
  --disable-version-check \
  --no-rewrite-rule-ids \
  --strict \
  --exclude test \
  --exclude cypress \
  --exclude rsn \
  --exclude data/static/codefixes \
  --exclude node_modules \
  --exclude frontend/src/assets/private \
  --exclude '*.min.js' \
  --json --output "$report" .

python - "$report" <<'PY'
import json
import sys

with open(sys.argv[1]) as source:
    report = json.load(source)
scanned = report.get("paths", {}).get("scanned", [])
if not scanned or report.get("errors"):
    raise SystemExit("SAST incomplete: no scanned files or analysis errors; inspect JSON")
print(f"SAST OK: {len(scanned)} files scanned, {len(report['results'])} findings")
PY
