"""Run inside the ZAP image: create a lab user, execute the plan, check reports."""

import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

TARGET = "http://juice-shop:3000"
out = Path(".local/reports/zap") / time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
out.mkdir(parents=True, exist_ok=False)
out = out.resolve()


def request(path, data=None):
    body = None if data is None else json.dumps(data).encode()
    req = urllib.request.Request(TARGET + path, data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as response:
        return json.load(response)


# Credentials belong only to a disposable lab account and are never printed.
email = f"zap-{secrets.token_hex(6)}@example.invalid"
password = secrets.token_hex(20)
version = request("/rest/admin/application-version")["version"]
if version != "20.5.0":
    raise SystemExit(f"Unexpected target version: {version}")
request("/api/Users", {"email": email, "password": password,
                       "passwordRepeat": password})
login = request("/rest/user/login", {"email": email, "password": password})
basket = str(int(login["authentication"]["bid"]))
del login
try:
    request(f"/rest/basket/{basket}")
except urllib.error.HTTPError as error:
    if error.code != 401:
        raise
else:
    raise SystemExit("Anonymous basket request unexpectedly succeeded")

expected = [TARGET + "/", TARGET + "/rest/products/search?q=apple",
            TARGET + f"/rest/basket/{basket}"]
metadata = {"target": TARGET, "version": version, "expected_urls": expected,
            "anonymous_basket_status": 401, "active_scan_path": "/rest/products/search",
            "coverage": "Selected API routes; no browser/SPA coverage",
            "active_scan_limit_minutes": 3, "status": "running"}
summary = out / "run.json"
summary.write_text(json.dumps(metadata, indent=2) + "\n")
env = dict(os.environ, ZAP_USER=email, ZAP_PASSWORD=password, ZAP_BASKET=basket,
           ZAP_REPORT_DIR=str(out), JAVA_OPTS="-Xmx1g")
print(f"Target ready; anonymous basket denied. Reports: {out}", flush=True)
with tempfile.TemporaryDirectory(prefix="zap-home-") as home:
    with (out / "scan.log").open("w") as log:
        try:
            result = subprocess.run(
                ["zap.sh", "-cmd", "-dir", home, "-autorun",
                 str(Path("config/zap/juice-shop.yaml").resolve())],
                env=env, stdout=log, stderr=subprocess.STDOUT, timeout=600)
        except subprocess.TimeoutExpired:
            metadata["status"] = "timeout"
            summary.write_text(json.dumps(metadata, indent=2) + "\n")
            raise SystemExit("ZAP exceeded 10 minutes; inspect scan.log")
metadata["zap_exit_code"] = result.returncode
metadata["status"] = "failed"
summary.write_text(json.dumps(metadata, indent=2) + "\n")
if result.returncode != 0:
    raise SystemExit(f"ZAP plan failed ({result.returncode}); inspect {out}/scan.log")
for name in ["juice-shop.json", "juice-shop.xml", "juice-shop.html", "urls.txt"]:
    if not (out / name).is_file() or not (out / name).stat().st_size:
        raise SystemExit(f"Missing or empty ZAP report: {name}")
report = json.loads((out / "juice-shop.json").read_text())
ET.parse(out / "juice-shop.xml")
urls = set((out / "urls.txt").read_text().splitlines())
if not set(expected).issubset(urls):
    raise SystemExit("Expected routes missing from ZAP URL export")
metadata.update(status="completed", zap_version=report["@version"],
                authenticated_basket_check="passed", exported_urls=len(urls),
                alert_types=sum(len(site.get("alerts", [])) for site in report["site"]))
summary.write_text(json.dumps(metadata, indent=2) + "\n")
print(f"DAST OK: {metadata['exported_urls']} exported URLs, {metadata['alert_types']} alert types; "
      "authenticated basket test passed. See run.json and scan.log for scope/limits.")
