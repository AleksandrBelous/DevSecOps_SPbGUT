#!/bin/sh
set -eu

cd "${CI_PROJECT_DIR:-$PWD}"
: "${JUICE_SHOP_IMAGE:?Set JUICE_SHOP_IMAGE to the pinned image}"

mkdir -p .local/reports/trivy
trivy image \
  --image-src remote \
  --image-config-scanners secret \
  --scanners secret \
  --format json \
  --output .local/reports/trivy/juice-shop-secrets-image.json \
  --timeout 15m \
  --exit-code 0 \
  --no-progress \
  "$JUICE_SHOP_IMAGE"
test -s .local/reports/trivy/juice-shop-secrets-image.json
