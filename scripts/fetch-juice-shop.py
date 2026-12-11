"""Fetch the pinned source archive, verify it, and unpack it for analysis."""

import hashlib
import json
from pathlib import Path
import shutil
import tarfile
import urllib.request


target = json.loads(Path("config/targets.json").read_text())["juice-shop"]
commit = target["source_commit"]
archive = Path(".local/cache/juice-shop") / f"{commit}.tar.gz"
archive.parent.mkdir(parents=True, exist_ok=True)

if archive.is_file():
    print(f"CACHE HIT: {archive}", flush=True)
else:
    print(f"CACHE MISS: downloading {target['source_archive_url']}", flush=True)
    temporary = archive.with_suffix(".part")
    with urllib.request.urlopen(target["source_archive_url"], timeout=60) as response:
        with temporary.open("wb") as output:
            shutil.copyfileobj(response, output)
    temporary.replace(archive)

with archive.open("rb") as source:
    checksum = hashlib.file_digest(source, "sha256").hexdigest()
if checksum != target["source_archive_sha256"]:
    archive.unlink()
    raise SystemExit("SHA256 MISMATCH: archive removed; source will not be scanned")
print(f"SHA256 OK: {checksum}", flush=True)

destination = Path(".local/sources/juice-shop")
if destination.exists():
    shutil.rmtree(destination)
destination.mkdir(parents=True)
with tarfile.open(archive) as source:
    source.extractall(destination, filter="data")

root = destination / f"juice-shop-{commit}"
package = json.loads((root / "package.json").read_text())
if package["version"] != target["version"]:
    raise SystemExit("Source version does not match config/targets.json")
for name in [target["source_license_file"], "package-lock.json", "frontend/package-lock.json"]:
    if not (root / name).is_file():
        raise SystemExit(f"Missing source file: {name}")
print(f"SOURCE OK: Juice Shop {package['version']}, commit {commit}")
print(f"Source directory: {root}")
