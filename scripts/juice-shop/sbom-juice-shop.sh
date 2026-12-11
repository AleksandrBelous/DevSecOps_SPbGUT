#!/bin/sh
set -eu

cd "${CI_PROJECT_DIR:-$PWD}"
: "${JUICE_SHOP_IMAGE:?Set JUICE_SHOP_IMAGE to the pinned image}"
case "$JUICE_SHOP_IMAGE" in
  *@sha256:*) ;;
  *) echo 'SBOM requires an image pinned by digest' >&2; exit 1 ;;
esac

report_dir=.local/reports/sbom
mkdir -p "$report_dir"
source_dir="$report_dir/inputs/juice-shop"
mkdir -p "$source_dir/frontend"
for file in package.json package-lock.json frontend/package.json frontend/package-lock.json; do
  test -s "apps/juice-shop/$file"
  cp "apps/juice-shop/$file" "$source_dir/$file"
done

# CycloneDX export inventories packages without a vulnerability database scan.
# Vulnerabilities and secrets are reported by the SCA jobs in Trivy JSON.
trivy image \
  --image-src "${SBOM_IMAGE_SRC:-remote}" \
  --platform linux/amd64 \
  --pkg-types os,library \
  --format cyclonedx \
  --output "$report_dir/image.cdx.json" \
  --timeout 15m \
  --no-progress \
  "$JUICE_SHOP_IMAGE"
test -s "$report_dir/image.cdx.json"

trivy fs \
  --pkg-types library \
  --include-dev-deps \
  --format cyclonedx \
  --output "$report_dir/source.cdx.json" \
  --timeout 15m \
  --no-progress \
  "$source_dir"
python3 scripts/juice-shop/merge-sbom.py "$report_dir"

{
  trivy --version
  python3 --version
  printf 'Image: %s\nPlatform: linux/amd64\n' "$JUICE_SHOP_IMAGE"
  printf 'Generated: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'Commit: %s\nPipeline: %s\nJob: %s\n' \
    "${CI_COMMIT_SHA:-local}" "${CI_PIPELINE_ID:-local}" "${CI_JOB_ID:-local}"
} > "$report_dir/generation.txt"

cd "$report_dir"
sha256sum sbom-juice-shop.cdx.json > sbom-juice-shop.cdx.json.sha256
cat generation.txt
cat sbom-juice-shop.cdx.json.sha256
