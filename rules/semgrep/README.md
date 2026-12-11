# Semgrep rule snapshots

## JavaScript / TypeScript rules

Snapshot downloaded on 2026-12-11 from https://semgrep.dev/c/p/javascript.
Contains 74 community rules. The `p/typescript` pack had the same 74 rule IDs,
so only one pack is stored and scanned.

SHA256 of `javascript.yml`:
`745b13761f38588a36695be1da76b251369d4f6f61c22122a21e4386eae46b90`

Upstream rule metadata, attribution and license notices are preserved unchanged.
License: [Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license).
CI uses this local snapshot, without fetching registry rules on each run.

Scope: Juice Shop JavaScript/TypeScript application code. The scan explicitly
excludes `test`, `cypress`, `rsn`, `node_modules`, educational code fragments
in `data/static/codefixes` (these include deliberately incomplete syntax), frontend
vendored assets (`frontend/src/assets/private`) and minified JavaScript. Semgrep's
default
ignore rules and Git ignore rules also apply. The scan runs in the pinned
`apps/juice-shop` Git submodule; no source archive is downloaded by the scan script.

The JSON report records findings, scanned paths and analysis errors. This is
a community rules scan, not proof of complete coverage or exploitability.

## Java rules

Snapshot downloaded on 2026-12-11 from https://semgrep.dev/c/p/java.
Contains 60 community rules; upstream languages are Java and, for some rules,
Kotlin. The snapshot is preserved unchanged, including metadata and attribution.
License: [Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license).

SHA256 of `java.yml`:
`7d0e2b65102ae62df716d06ed5cc66d095773416b880aec6771d1b6af70dab0e`

Scope: `apps/webgoat/src/main/java` in the pinned WebGoat submodule, including
server, container, WebWolf and deliberately vulnerable lessons. Tests, resources,
JavaScript and build files are outside this Java scan's target directory.
Semgrep's default ignore rules still apply; the script checks that every `.java`
file in the target directory appears in the report's scanned paths.

Semgrep CE 1.189.0 uses the local snapshot with metrics and version checks disabled.
No compilation or running WebGoat is required. The script fails on analysis errors
or missing Java targets; findings alone do not fail the job. The initial local
check scanned all 322 Java files with 60 rules: 19 findings, 0 analysis errors.
This does not prove absence of other vulnerabilities or exploitability of findings.
