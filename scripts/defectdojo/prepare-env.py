"""Create local DefectDojo secrets once; never print or replace their values."""

import os
import secrets
from pathlib import Path

root = Path(__file__).resolve().parents[2]
destination = root / ".local/secrets/defectdojo.env"
destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
for name in ("postgres", "media", "valkey"):
    (root / ".local/state/defectdojo" / name).mkdir(parents=True, exist_ok=True)

try:
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
except FileExistsError:
    print("Existing DefectDojo secrets retained.")
else:
    with os.fdopen(descriptor, "w") as output:
        output.write(
                "# Local secrets: preserve together with the DefectDojo database.\n"
        )
        for name, value in {
                "DD_DATABASE_PASSWORD": secrets.token_hex(24),
                "DD_SECRET_KEY": secrets.token_hex(32),
                "DD_CREDENTIAL_AES_256_KEY": secrets.token_hex(16),
                "DD_ADMIN_PASSWORD": secrets.token_urlsafe(24),
        }.items():
            output.write(f"{name}={value}\n")
    print("Created .local/secrets/defectdojo.env (0600); values not displayed.")
