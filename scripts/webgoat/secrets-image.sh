#!/bin/sh
set -eu

cd "${CI_PROJECT_DIR:-$PWD}"
: "${WEBGOAT_IMAGE:?Set WEBGOAT_IMAGE to the pinned image}"

mkdir -p .local/reports/trivy
trivy image \
  --image-src remote \
  --image-config-scanners secret \
  --scanners secret \
  --format json \
  --output .local/reports/trivy/webgoat-secrets-image.json \
  --timeout 15m \
  --exit-code 0 \
  --no-progress \
  "$WEBGOAT_IMAGE"
test -s .local/reports/trivy/webgoat-secrets-image.json
