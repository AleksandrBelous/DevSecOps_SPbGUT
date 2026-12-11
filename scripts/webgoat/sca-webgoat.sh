#!/bin/sh
set -eu

cd "${CI_PROJECT_DIR:-$PWD}"
: "${WEBGOAT_IMAGE:?Set WEBGOAT_IMAGE to the pinned image}"
report=.local/reports/trivy/webgoat-image.json
mkdir -p "$(dirname "$report")"

# Scan both OS packages and Java libraries inside the packaged application.
trivy image \
  --image-src remote \
  --scanners vuln,secret \
  --image-config-scanners secret \
  --pkg-types os,library \
  --list-all-pkgs \
  --format json \
  --output "$report" \
  --timeout 15m \
  --exit-code 0 \
  --no-progress \
  "$WEBGOAT_IMAGE"
test -s "$report"

# An OS-only report is not sufficient: require known runtime Java libraries.
# Use Trivy's JSON reader rather than installing another tool in the job.
packages=$(mktemp)
trap 'rm -f "$packages"' EXIT
trivy convert --format template \
  --template '{{range .}}{{if eq .Type "jar"}}{{range .Packages}}{{println .Name}}{{end}}{{end}}{{end}}' \
  "$report" > "$packages"
for package in org.springframework:spring-core com.thoughtworks.xstream:xstream org.hsqldb:hsqldb; do
  if ! grep -Fxq "$package" "$packages"; then
    echo "SCA incomplete: expected Java library missing: $package" >&2
    exit 1
  fi
done
printf 'SCA OK: %s Java package records; Spring, XStream and HSQLDB found\n' "$(wc -l < "$packages")"
