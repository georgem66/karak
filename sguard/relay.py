from sguard import boundary
from sguard import ledger as log


def envelope(peer: str, dest: str, data: dict) -> str:
    if peer != "lab":
        raise ValueError("untrusted sender")
    return boundary.clean(dest, data)["id"]


import json
import sqlite3
from contextlib import closing
from pathlib import Path


def unique(pairs: list) -> dict:
    if len(pairs) != len(dict(pairs)):
        raise ValueError("duplicate field")
    return dict(pairs)


def accept(path: Path, peer: str, dest: str, raw: bytes, header: str) -> str:
    if not 0 < len(raw) <= 2048:
        raise ValueError("size")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    key = envelope(peer, dest, data)
    if header != key:
        raise ValueError("delivery id")
    item = json.dumps(data, sort_keys=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS inbox(id TEXT PRIMARY KEY, body TEXT NOT NULL)")
        db.execute("INSERT OR IGNORE INTO inbox VALUES(?,?)", (key, item))
        if db.execute("SELECT body FROM inbox WHERE id=?", (key,)).fetchone()[0] != item:
            raise ValueError("conflict")
    return key


import ssl


def contexts(folder: Path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    site = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for ctx, name in ((site, "site"), (client, "lab")):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(folder / "ca.pem"))
        ctx.load_cert_chain(folder / f"{name}.pem", folder / f"{name}.key")
    return site, client


from http.server import BaseHTTPRequestHandler, HTTPServer


def listener(ctx: ssl.SSLContext, dest: str, path: Path) -> HTTPServer:
    class Handler(BaseHTTPRequestHandler):
        timeout = 2

        def log_message(self, fmt: str, *args: object) -> None:
            return None

        def do_POST(self) -> None:
            try:
                names = self.connection.getpeercert().get("subjectAltName", ())
                lengths = self.headers.get_all("Content-Length", [])
                if (names != (("DNS", "lab.invalid"),) or self.path != "/inbox"
                        or "Transfer-Encoding" in self.headers or len(lengths) != 1
                        or len(self.headers.get_all("Idempotency-Key", [])) != 1
                        or self.headers.get_content_type() != "application/json"):
                    raise ValueError("request")
                n = int(lengths[0])
                if not 0 < n <= 2048:
                    raise ValueError("length")
                raw = self.rfile.read(n)
                if len(raw) != n:
                    raise ValueError("short body")
                key = accept(path, "lab", dest, raw, self.headers["Idempotency-Key"])
            except (ValueError, OSError, sqlite3.Error, RecursionError):
                self.send_error(400, "Rejected")
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"receipt": key}).encode())
    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server


import httpx
from sguard import alerts


def send_local(port: int, ctx: ssl.SSLContext, dest: str, data: dict) -> str:
    url = f"https://127.0.0.1:{port}/inbox"
    with httpx.Client(verify=ctx, trust_env=False) as client:
        return alerts.sender({dest: (url, client)})(dest, data)


from collections.abc import Callable


def fanout(db: log.DB, ports: dict[str, int], ctx: ssl.SSLContext,
           now: int, alarm: Callable) -> int:
    def send(dest: str, data: dict) -> str:
        if dest not in ports:
            raise ValueError("unbound recipient")
        return send_local(ports[dest], ctx, dest, data)
    count = 0
    for _ in range(len(ports)):
        if not alerts.deliver(db, now, send, alarm):
            break
        count += 1
    return count
