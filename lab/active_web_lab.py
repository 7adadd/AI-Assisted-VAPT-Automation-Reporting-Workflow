#!/usr/bin/env python3
"""Loopback-only intentionally vulnerable fixture for Active Mode smoke tests.

Run inside WSL: ``python3 lab/active_web_lab.py 8765``. Never expose this fixture.
"""
from __future__ import annotations

import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - stdlib handler API
        parsed = urlsplit(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path == "/":
            body = ("<html><title>Active lab</title><form action='/search'><input name='q'></form>"
                    "<a href='/search?q=test'>Search</a><a href='/item?id=1'>Item</a></html>")
            return self._send(200, body)
        if parsed.path == "/search":
            query = params.get("q", [""])[0]
            # Deliberately unencoded reflection for Dalfox verification.
            return self._send(200, f"<html><title>Search</title><div id='result'>{query}</div></html>")
        if parsed.path == "/item":
            value = params.get("id", ["1"])[0]
            try:
                db = sqlite3.connect(":memory:")
                db.execute("CREATE TABLE items(id INTEGER, name TEXT)")
                db.execute("INSERT INTO items VALUES (1, 'lab-item')")
                # Deliberately injectable fixture; sqlmap is permitted only on loopback in smoke tests.
                row = db.execute("SELECT name FROM items WHERE id = " + value).fetchone()
                return self._send(200, row[0] if row else "not found")
            except sqlite3.Error as exc:
                return self._send(500, "SQLite error: " + str(exc))
            finally:
                try:
                    db.close()
                except (NameError, sqlite3.Error):
                    pass
        if parsed.path == "/admin/":
            return self._send(200, "<html><title>Admin</title><h1>Lab admin index</h1></html>")
        return self._send(404, "not found")

    def _send(self, status: int, body: str):
        raw = body.encode("utf-8", errors="replace")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Intentionally vulnerable loopback fixture on 127.0.0.1:{port}", flush=True)
    server.serve_forever()
