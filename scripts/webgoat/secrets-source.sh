#!/bin/sh
set -eu

cd "${CI_PROJECT_DIR:-$PWD}"
test -s apps/webgoat/pom.xml

mkdir -p .local/reports/trivy
trivy fs \
  --scanners secret \
  --format json \
  --output .local/reports/trivy/webgoat-secrets-source.json \
  --timeout 15m \
  --exit-code 0 \
  --no-progress \
  apps/webgoat
test -s .local/reports/trivy/webgoat-secrets-source.json
