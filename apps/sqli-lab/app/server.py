"""Local SQL injection training target. The unsafe query is intentional."""

import json
import os
import sqlite3
from contextlib import closing
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

USERS = (("alice", "reader"), ("bob", "editor"), ("admin", "admin"))
MAX_INPUT_LENGTH = 1024


def lookup(name):
    # Each call starts with the same synthetic data and owns its connection.
    with closing(sqlite3.connect(":memory:")) as database:
        database.execute(
                "CREATE TABLE users (name TEXT PRIMARY KEY, role TEXT NOT NULL)"
        )
        database.executemany("INSERT INTO users VALUES (?, ?)", USERS)
        # Vulnerable baseline: this is the one query to fix in the next step.
        return database.execute(
                f"SELECT name, role FROM users WHERE name = '{name}'"
        ).fetchall()


def json_response(status, value):
    return status, {
            "Content-Type": "application/json; charset=utf-8",
            "X-Content-Type-Options": "nosniff",
    }, json.dumps(value, ensure_ascii=False)


def dispatch(url, headers):
    parsed = urlsplit(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    if parsed.path == "/health":
        return json_response(200, { "status": "ok" })
    if parsed.path == "/users":
        name = query.get("name", [""])[0]
        if len(name) > MAX_INPUT_LENGTH:
            return json_response(413, { "error": "name exceeds 1024 characters" })
        return json_response(200, lookup(name))
    if parsed.path == "/echo":
        value = query.get("q", [""])[0]
        if len(value) > MAX_INPUT_LENGTH:
            return json_response(413, { "error": "q exceeds 1024 characters" })
        return 200, {
                "Content-Type": "text/html; charset=utf-8",
                "X-Content-Type-Options": "nosniff",
        }, "<!doctype html><title>Echo</title><pre>" + escape(value) + "</pre>"
    if parsed.path == "/admin":
        token = os.environ.get("ADMIN_TOKEN")
        if token and headers.get("Authorization") == f"Bearer {token}":
            return json_response(200, { "status": "authorized" })
        return json_response(403, { "error": "forbidden" })
    return json_response(404, { "error": "not found" })


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            status, headers, body = dispatch(self.path, self.headers)
        except sqlite3.Error as error:
            # Direct fuzzing observes the exception; HTTP represents it as 500.
            status, headers, body = json_response(
                    500,
                    { "error": "database query failed", "type": type(error).__name__ }
            )
        content = body.encode("utf-8")
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


if __name__ == "__main__":
    address = (os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8000")))
    with ThreadingHTTPServer(address, Handler) as server:
        print(f"SQLi baseline listening on {address[0]}:{address[1]}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
