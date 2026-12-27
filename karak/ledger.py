import asyncio
import re
import sqlite3
from pathlib import Path


class DB(sqlite3.Connection):
    wake: asyncio.Event
    local_term: object | None = None


TARGETS = {
    "reports": ("app-owner", "zone-web"),
    "uplink": ("net-owner", "zone-net"),
    "desk": ("it-owner", "zone-office"),
    "unknown": ("duty", "zone-watch"),
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases(
 id INTEGER PRIMARY KEY, point TEXT NOT NULL, tag TEXT NOT NULL,
 event TEXT NOT NULL UNIQUE, phase TEXT NOT NULL, opened INTEGER NOT NULL,
 rev INTEGER, sealed INTEGER
);
CREATE TABLE IF NOT EXISTS facts(
 seq INTEGER PRIMARY KEY, ticket INTEGER NOT NULL REFERENCES cases(id),
 ts INTEGER NOT NULL, actor TEXT NOT NULL, code TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS by_ticket ON facts(ticket,seq);
CREATE TABLE IF NOT EXISTS alerts(
 seq INTEGER REFERENCES facts(seq), dest TEXT NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, due INTEGER NOT NULL,
 state TEXT NOT NULL DEFAULT 'PENDING', PRIMARY KEY(seq,dest)
);
CREATE TABLE IF NOT EXISTS command(
 id INTEGER PRIMARY KEY CHECK(id=1), holder TEXT, epoch INTEGER,
 since INTEGER, until_ts INTEGER
);
"""


def open_db(path: Path | str = ":memory:") -> DB:
    db = sqlite3.connect(path, isolation_level="IMMEDIATE", timeout=5.0, factory=DB)
    db.wake = asyncio.Event()
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=5000")
    if str(path) != ":memory:":
        db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    return db


def routes(point: str) -> tuple[str, ...]:
    return ("soc", *TARGETS[point])


def case(db: DB, ticket: int) -> sqlite3.Row:
    row = db.execute("SELECT * FROM cases WHERE id=?", (ticket,)).fetchone()
    if row is None:
        raise LookupError("unknown incident")
    return row


def record(db: DB, ticket: int, now: int, actor: str, code: str,
           alert: bool = False) -> int:
    if type(now) is not int or not 0 <= now < 2**63:
        raise ValueError("clock")
    seq = db.execute(
        "INSERT INTO facts(ticket,ts,actor,code) VALUES(?,?,?,?)",
        (ticket, now, actor, code),
    ).lastrowid
    if seq is None:
        raise sqlite3.OperationalError("missing fact id")
    if alert:
        db.executemany("INSERT INTO alerts(seq,dest,due) VALUES(?,?,?)",
                       [(seq, d, now) for d in routes(case(db, ticket)["point"])])
    return int(seq)


def enqueue(db: DB, point: str, tag: str, event: str, now: int) -> tuple[int, bool]:
    if not db.in_transaction:
        raise ValueError("transaction required")
    if point not in TARGETS or tag not in {"denial", "export", "signal", "gap"}:
        raise ValueError("scope")
    if type(event) is not str or not re.fullmatch("[a-f0-9]{32}", event):
        raise ValueError("event")
    if type(now) is not int or not 0 <= now < 2**63:
        raise ValueError("clock")
    old = db.execute("SELECT * FROM cases WHERE event=?", (event,)).fetchone()
    if old:
        if (old["point"], old["tag"]) != (point, tag):
            raise ValueError("conflict")
        return int(old["id"]), False
    ticket_id = db.execute(
        "INSERT INTO cases(point,tag,event,phase,opened) VALUES(?,?,?,'NOTICE',?)",
        (point, tag, event, now),
    ).lastrowid
    if ticket_id is None:
        raise sqlite3.OperationalError("missing case id")
    ticket = int(ticket_id)
    record(db, ticket, now, "intake", "NOTICE", True)
    return ticket, True


def notice(db: DB, point: str, tag: str, event: str, now: int) -> int:
    with db:
        db.execute("BEGIN IMMEDIATE")
        ticket, created = enqueue(db, point, tag, event, now)
    if created:
        db.wake.set()
    return ticket


def feed(db: DB, ticket: int, after: int = 0) -> list[tuple]:
    rows = db.execute("SELECT seq,ts,actor,code FROM facts "
                      "WHERE ticket=? AND seq>? ORDER BY seq LIMIT 100", (ticket, after))
    return [tuple(row) for row in rows]
