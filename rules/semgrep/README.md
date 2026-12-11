# JavaScript / TypeScript rules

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
