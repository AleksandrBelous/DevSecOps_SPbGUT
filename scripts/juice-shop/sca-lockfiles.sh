#!/bin/sh
set -eu

cd "${CI_PROJECT_DIR:-$PWD}"

test -s apps/juice-shop/package-lock.json
test -s apps/juice-shop/frontend/package-lock.json
mkdir -p .local/reports/trivy
trivy fs \
  --scanners vuln,secret \
  --pkg-types library \
  --include-dev-deps \
  --list-all-pkgs \
  --format json \
  --output .local/reports/trivy/juice-shop-lockfiles.json \
  --timeout 15m \
  --exit-code 0 \
  --no-progress \
  apps/juice-shop
test -s .local/reports/trivy/juice-shop-lockfiles.json
