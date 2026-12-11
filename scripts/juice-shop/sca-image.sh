#!/bin/sh
set -eu

cd "${CI_PROJECT_DIR:-$PWD}"
: "${JUICE_SHOP_IMAGE:?Set JUICE_SHOP_IMAGE to the pinned image}"

mkdir -p .local/reports/trivy
trivy image \
  --image-src remote \
  --scanners vuln,secret \
  --image-config-scanners secret \
  --list-all-pkgs \
  --format json \
  --output .local/reports/trivy/juice-shop-image.json \
  --timeout 15m \
  --exit-code 0 \
  --no-progress \
  "$JUICE_SHOP_IMAGE"
test -s .local/reports/trivy/juice-shop-image.json
