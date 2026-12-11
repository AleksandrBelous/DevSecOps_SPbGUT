"""Create a lab user and write credentials/basket ID to a private shell env file."""

import json
import os
import secrets
import shlex
import sys
import urllib.request
from pathlib import Path

TARGET = "http://juice-shop:3000"


def request(path, data):
    req = urllib.request.Request(
            TARGET + path, data=json.dumps(data).encode(),
            headers={ "Content-Type": "application/json" }
    )
    with urllib.request.urlopen(req, timeout=15) as response:
        return json.load(response)


if len(sys.argv) != 2:
    raise SystemExit("Usage: prepare-juice-shop-user.py OUTPUT_ENV_FILE")

email = f"zap-{secrets.token_hex(6)}@example.invalid"
password = secrets.token_hex(20)
request(
        "/api/Users", {
                "email": email, "password": password,
                "passwordRepeat": password
        }
)
# Login creates the user's basket; ZAP will perform its own login during the scan.
login = request("/rest/user/login", { "email": email, "password": password })
values = {
        "ZAP_USER": email, "ZAP_PASSWORD": password,
        "ZAP_BASKET": str(int(login["authentication"]["bid"]))
}
output = Path(sys.argv[1])
fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as env_file:
    for name, value in values.items():
        env_file.write(f"export {name}={shlex.quote(value)}\n")
print("Juice Shop test user and basket prepared.")
