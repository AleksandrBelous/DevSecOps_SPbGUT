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
# Remove results from an earlier local run; stale outputs must not mask a failed collection.
rm -f "$report_dir/sbom-juice-shop.cdx.json" "$report_dir/containers-juice-shop.cdx.json" \
  "$report_dir/sbom-juice-shop.cdx.json.sha256" "$report_dir/containers-juice-shop.cdx.json.sha256" \
  "$report_dir/validation.json" "$report_dir/summary.json" "$report_dir/pending.json" \
  "$report_dir/enrichment.json" "$report_dir/coverage.json"
on_exit() {
  result=$?
  if [ "$result" -ne 0 ] && [ ! -s "$report_dir/validation.json" ]; then
    printf '{"status":"failed","errors":[{"phase":"collection","message":"Input collection failed; see job log"}]}\n' > "$report_dir/validation.json"
  fi
}
trap on_exit EXIT
{
  trivy --version
  python3 --version
  rhash --version
  skopeo --version
  umoci --version
  python3 -c 'from importlib.metadata import version; print("jsonschema", version("jsonschema")); print("packageurl-python", version("packageurl-python"))'
  printf 'Image: %s\nPlatform: linux/amd64\n' "$JUICE_SHOP_IMAGE"
  printf 'Generated: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf 'Commit: %s\nPipeline: %s\nJob: %s\n' \
    "${CI_COMMIT_SHA:-local}" "${CI_PIPELINE_ID:-local}" "${CI_JOB_ID:-local}"
} > "$report_dir/generation.txt"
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
python3 scripts/juice-shop/collect-sbom-inputs.py --output "$report_dir/enrichment-inputs"
python3 scripts/juice-shop/merge-sbom.py "$report_dir"
