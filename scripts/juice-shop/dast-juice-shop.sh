#!/usr/bin/env bash
# Shared local/CI entry point; authentication and scans are defined in the ZAP plan.
set -euo pipefail
project_dir="${CI_PROJECT_DIR:-$PWD}"
cd "$project_dir"
export ZAP_REPORT_DIR="${ZAP_REPORT_DIR:-$project_dir/.local/reports/zap}"
mkdir -p "$ZAP_REPORT_DIR"
zap_tmp=$(mktemp -d)
trap 'rm -rf "$zap_tmp"' EXIT

curl --fail --silent --show-error --retry 30 --retry-connrefused \
  --retry-delay 2 --retry-max-time 120 --max-time 5 \
  http://juice-shop:3000/rest/admin/application-version
python3 scripts/juice-shop/prepare-juice-shop-user.py "$zap_tmp/user.env"
set +x
. "$zap_tmp/user.env"
test "$(curl --silent --show-error --max-time 10 -o /dev/null -w '%{http_code}' \
  "http://juice-shop:3000/rest/basket/$ZAP_BASKET")" = 401

timeout 10m zap.sh -cmd -dir "$zap_tmp/home" \
  -autorun "$project_dir/config/zap/juice-shop.yaml" \
  2>&1 | tee "$ZAP_REPORT_DIR/scan.log"
for report in juice-shop.json juice-shop.xml juice-shop.html urls.txt; do
  test -s "$ZAP_REPORT_DIR/$report"
done
echo 'DAST completed; reports saved.'
