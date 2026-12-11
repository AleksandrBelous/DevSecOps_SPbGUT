#!/bin/sh
set -eu

# The official image contains Chromium; the matching Python client is separate.
if [ -n "${PIP_CACHE_DIR:-}" ]; then
  mkdir -p "$PIP_CACHE_DIR"
fi
python -m pip install --disable-pip-version-check --root-user-action=ignore 'playwright==1.64.1'
python scripts/defectdojo/export-pdf.py
