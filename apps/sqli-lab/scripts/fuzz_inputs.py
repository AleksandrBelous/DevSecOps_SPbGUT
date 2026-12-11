"""Adapted reference mutation harness: save/replay the corpus and record responses.

This is bounded deterministic fuzzing, not coverage-guided fuzzing. Exceptions
are observations to investigate; a completed run does not mean the app is safe.
"""

import argparse
import hashlib
import importlib.util
import json
import random
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

SEED = 569392024
ROOT = Path(__file__).resolve().parents[1]
ROUTES = (("users", "name"), ("echo", "q"))


def make_corpus():
    rng = random.Random(SEED)
    seeds = [
            "", "alice", "'", "\x00", "<script>alert(1)</script>", "' OR 1=1 -- ", "Я🙂"
    ]
    # Keep the reference PRNG calls and their order unchanged.
    values = [
            rng.choice(seeds) + "".join(
                    rng.choice("abc'<>;&\x00Я") for _ in range(rng.randrange(64))
            )
            for _ in range(500)
    ]
    # One additional group: short edge cases, combining Unicode, length limits.
    boundary = [
            "", "'", "\x00", "Я🙂", "e\u0301", "a" * 1023,
            "a" * 1024, "a" * 1025, "🙂" * 1024, "🙂" * 1025
    ]
    cases = []
    for index, value in enumerate(values + boundary):
        for route, parameter in ROUTES:
            cases.append(
                    {
                            "id": len(cases), "case": index,
                            "group": "reference" if index < 500 else "student-boundary",
                            "route": route, "parameter": parameter, "value": value,
                            "url": "/" + route + "?" + urlencode({ parameter: value }),
                    }
            )
    return { "schema": 1, "seed": SEED, "cases": cases }


def write_new(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
            "--corpus", type=Path, default=Path("evidence/fuzz/corpus.json")
    )
    parser.add_argument(
            "--output", type=Path, default=Path("evidence/fuzz/results.json")
    )
    args = parser.parse_args()
    if args.output.exists():
        parser.error(
                "Output already exists; choose a new path to preserve earlier results"
        )
    if args.corpus.exists():
        corpus = json.loads(args.corpus.read_text(encoding="utf-8"))
        print(f"CORPUS REPLAY: {args.corpus}")
    else:
        corpus = make_corpus()
        write_new(args.corpus, corpus)
        print(f"CORPUS CREATED: {args.corpus}")
    if corpus.get("schema") != 1 or corpus.get("seed") != SEED:
        parser.error("Unsupported corpus schema or seed")
    if not isinstance(corpus.get("cases"), list) or not corpus["cases"]:
        parser.error("Corpus must contain test cases")
    for index, case in enumerate(corpus["cases"]):
        if (case["id"] != index or (case["route"], case["parameter"]) not in ROUTES
                or case["url"] != "/" + case["route"] + "?" + urlencode(
                        { case["parameter"]: case["value"] }
                )):
            parser.error(f"Invalid corpus case {index}")

    source = ROOT / "app/server.py"
    spec = importlib.util.spec_from_file_location("target", source)
    target = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(target)
    started = datetime.now(timezone.utc).isoformat()
    failures, responses = [], []
    for case in corpus["cases"]:
        record = { key: case[key] for key in ("id", "case", "group", "route", "url") }
        try:
            status, headers, body = target.dispatch(case["url"], { })
            responses.append({ **record, "status": status, "body": body })
        except Exception as exc:
            failures.append(
                    { **record, "exception": type(exc).__name__, "message": str(exc) }
            )

    result = {
            "seed": corpus["seed"], "cases": len(corpus["cases"]),
            "started_utc": started,
            "finished_utc": datetime.now(timezone.utc).isoformat(),
            "python_version": sys.version, "sqlite_version": sqlite3.sqlite_version,
            "corpus_sha256": hashlib.sha256(args.corpus.read_bytes()).hexdigest(),
            "target_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "harness_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "groups": dict(Counter(case["group"] for case in corpus["cases"])),
            "failures": failures, "responses": responses,
    }
    write_new(args.output, result)
    print(
            f'{result["cases"]} calls, {len(failures)} exception observations; triage required'
    )
    print("Exceptions:", dict(Counter(case["exception"] for case in failures)))
    print("Response codes:", dict(Counter(case["status"] for case in responses)))


if __name__ == "__main__":
    main()
