#!/bin/sh
set -eu

cd "${CI_PROJECT_DIR:-$PWD}"
test -s apps/juice-shop/package.json

mkdir -p .local/reports/trivy
trivy fs \
  --scanners secret \
  --format json \
  --output .local/reports/trivy/juice-shop-secrets-source.json \
  --timeout 15m \
  --exit-code 0 \
  --no-progress \
  apps/juice-shop
test -s .local/reports/trivy/juice-shop-secrets-source.json
