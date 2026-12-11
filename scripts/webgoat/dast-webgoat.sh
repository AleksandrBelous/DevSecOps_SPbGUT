#!/usr/bin/env bash
set -euo pipefail
set +x

project_dir="${CI_PROJECT_DIR:-$PWD}"
cd "$project_dir"
export WEBGOAT_URL="${WEBGOAT_URL:-http://webgoat:8081/WebGoat}"
# Public demo credentials seeded by this pinned WebGoat release, not GitLab root.
export ZAP_USER="${ZAP_USER:-webgoat-user}"
export ZAP_PASSWORD="${ZAP_PASSWORD:-webgoat}"
export ZAP_REPORT_DIR="${ZAP_REPORT_DIR:-$project_dir/.local/reports/zap/webgoat}"
mkdir -p "$ZAP_REPORT_DIR"
zap_tmp=$(mktemp -d)
cleanup() {
  if [[ -f "$zap_tmp/home/zap.log" ]]; then
    cp "$zap_tmp/home/zap.log" "$ZAP_REPORT_DIR/zap.log"
  fi
  rm -rf "$zap_tmp"
}
trap cleanup EXIT

curl --fail --silent --show-error --retry 30 --retry-connrefused \
  --retry-delay 2 --retry-max-time 180 --max-time 5 \
  "$WEBGOAT_URL/actuator/health" > /dev/null
# Without a session the protected menu must redirect to login (no -L).
test "$(curl --silent --show-error --max-time 10 -o /dev/null -w '%{http_code}' \
  "$WEBGOAT_URL/service/lessonmenu.mvc")" = 302
echo 'Anonymous access check OK: protected menu returns 302'

timeout 10m zap.sh -Xmx1g -cmd -dir "$zap_tmp/home" \
  -autorun "$project_dir/config/zap/webgoat.yaml" \
  2>&1 | tee "$ZAP_REPORT_DIR/scan.log"
for report in webgoat.json webgoat.xml webgoat.html urls.txt; do
  test -s "$ZAP_REPORT_DIR/$report"
done
echo 'WebGoat DAST completed; authenticated checks and reports passed.'
