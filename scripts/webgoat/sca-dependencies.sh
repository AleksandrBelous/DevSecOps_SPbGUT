#!/bin/sh
set -eu

cd "${CI_PROJECT_DIR:-$PWD}"
test -s apps/webgoat/pom.xml
report=.local/reports/trivy/webgoat-dependencies.json
mkdir -p "$(dirname "$report")"

# Resolve parent POMs and transitive dependencies from Maven repositories.
# No --offline-scan: missing metadata must not silently reduce coverage.
trivy fs \
  --config config/trivy/webgoat.yaml \
  --scanners vuln,secret \
  --pkg-types library \
  --list-all-pkgs \
  --format json \
  --output "$report" \
  --timeout 15m \
  --exit-code 0 \
  --no-progress \
  apps/webgoat
test -s "$report"

packages=$(mktemp)
trap 'rm -f "$packages"' EXIT
trivy convert --format template \
  --template '{{range .}}{{if eq .Type "pom"}}{{range .Packages}}{{printf "%s\t%s\n" .Name .Version}}{{end}}{{end}}{{end}}' \
  "$report" > "$packages"
test -s "$packages"
awk -F '\t' '
  NF != 2 || $2 == "" || $2 ~ /\$\{/ {
    print "SCA incomplete: unresolved Maven package/version: " $0 > "/dev/stderr"
    failed = 1
  }
  END { exit failed }
' "$packages"
for package in org.springframework.boot:spring-boot org.springframework:spring-core com.thoughtworks.xstream:xstream org.hsqldb:hsqldb; do
  if ! awk -F '\t' -v expected="$package" '$1 == expected { found = 1 } END { exit !found }' "$packages"; then
    echo "SCA incomplete: expected Maven dependency missing: $package" >&2
    exit 1
  fi
done
printf 'SCA dependencies OK: %s Maven package records with resolved versions\n' "$(wc -l < "$packages")"
