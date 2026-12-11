"""Small bounded loopback HTTP measurement for LR-7.

This is a sequential smoke measurement, not a stress or DDoS test.
"""

import argparse
import json
import resource
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import urlopen

ALLOWED_HOSTS = { "127.0.0.1" }
REQUESTS_PER_ROUTE = 100
TIMEOUT_SECONDS = 3.0


def validate_base_url(value):
    parsed = urlsplit(value)
    if parsed.scheme != "http" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("base URL must be an http URL on 127.0.0.1")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("base URL must not contain a path, query, or fragment")
    return value.rstrip("/")


def measure(url, count, timeout):
    statuses = Counter()
    errors = Counter()
    started = time.monotonic()
    for _ in range(count):
        try:
            with urlopen(url, timeout=timeout) as response:
                response.read()
                statuses[str(response.status)] += 1
        except HTTPError as error:
            error.read()
            statuses[str(error.code)] += 1
        except Exception as error:  # record the observation, then finish the bound
            errors[type(error).__name__] += 1
    return {
            "requests": count,
            "elapsed_seconds": time.monotonic() - started,
            "status_codes": dict(statuses),
            "errors": dict(errors),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8083")
    parser.add_argument("--output", default="evidence/load/bounded-results.json")
    args = parser.parse_args()
    try:
        base_url = validate_base_url(args.base_url)
    except ValueError as error:
        parser.error(str(error))

    long_name = "a" * 1024
    started_utc = datetime.now(timezone.utc).isoformat()
    before_memory = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    results = {
            "started_utc": started_utc,
            "base_url": base_url,
            "requests_per_route": REQUESTS_PER_ROUTE,
            "timeout_seconds": TIMEOUT_SECONDS,
            "routes": {
                    "health": measure(
                            base_url + "/health", REQUESTS_PER_ROUTE, TIMEOUT_SECONDS
                            ),
                    "users_long_name": measure(
                            base_url + "/users?name=" + long_name,
                            REQUESTS_PER_ROUTE,
                            TIMEOUT_SECONDS,
                    ),
            },
            "maxrss_before_kib": before_memory,
            "maxrss_after_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    }
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output = output_path.open("x", encoding="utf-8")
    with output:
        json.dump(results, output, ensure_ascii=False, indent=2)
        output.write("\n")
    print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
