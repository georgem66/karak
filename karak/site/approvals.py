"""Human approval queue for a held action. Lab scope only."""

import re
import sqlite3
from collections.abc import Callable

from karak import ledger as log

SCHEMA_STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS approvals(
 req_id TEXT PRIMARY KEY, site TEXT NOT NULL, action TEXT NOT NULL,
 revision INTEGER NOT NULL, requester TEXT NOT NULL, expires INTEGER NOT NULL,
 requested_at INTEGER NOT NULL, decision TEXT, approver TEXT, decided_at INTEGER,
 consumed_at INTEGER
)""",
    """CREATE TABLE IF NOT EXISTS approval_log(
 seq INTEGER PRIMARY KEY, req_id TEXT NOT NULL, ts INTEGER NOT NULL,
 actor TEXT NOT NULL, event TEXT NOT NULL
)""",
)

ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
NAME_RE = re.compile(r"[a-z][a-z0-9_.-]{0,47}")
ACTION_RE = re.compile(r"[a-z][a-z0-9_.]{0,63}")
DECISIONS = {"APPROVE": "APPROVED", "DENY": "DENIED"}
BLOCKED_ROLES = {"model", "assistant", "leader", "agent"}


def _init(db: log.DB) -> None:
    """Initialize schema without implicitly committing an outer transaction."""
    for stmt in SCHEMA_STATEMENTS:
        db.execute(stmt)
    cols = {row[1] for row in db.execute("PRAGMA table_info(approvals)").fetchall()}
    if "consumed_at" not in cols:
        db.execute("ALTER TABLE approvals ADD COLUMN consumed_at INTEGER")


def _text(pattern: re.Pattern, value: str) -> None:
    if type(value) is not str or not pattern.fullmatch(value):
        raise ValueError("invalid text")


def _clock(value: int) -> None:
    if type(value) is not int or not 0 <= value < 2**63:
        raise ValueError("invalid clock")


def _log(db: log.DB, req_id: str, now: int, actor: str, event: str) -> None:
    db.execute("INSERT INTO approval_log(req_id,ts,actor,event) VALUES(?,?,?,?)",
               (req_id, now, actor, event))


def request(db: log.DB, req_id: str, site: str, action: str, revision: int,
            requester: str, now: int, expires: int) -> None:
    _text(ID_RE, req_id)
    _text(NAME_RE, site)
    _text(ACTION_RE, action)
    _text(NAME_RE, requester)
    _clock(now)
    _clock(expires)
    if type(revision) is not int or revision < 0 or expires <= now:
        raise ValueError("invalid request")
    with db:
        db.execute("BEGIN IMMEDIATE")
        _init(db)
        row = db.execute("SELECT site,action,revision,requester,expires,requested_at "
                         "FROM approvals WHERE req_id=?", (req_id,)).fetchone()
        if row is not None:
            if tuple(row) == (site, action, revision, requester, expires, now):
                return
            raise ValueError("conflicting request")
        db.execute("INSERT INTO approvals(req_id,site,action,revision,requester,expires,"
                   "requested_at) VALUES(?,?,?,?,?,?,?)",
                   (req_id, site, action, revision, requester, expires, now))
        _log(db, req_id, now, requester, "REQUESTED")


def _row(db: log.DB, req_id: str) -> sqlite3.Row:
    row = db.execute("SELECT action,requester,expires,requested_at,decision,site,revision,consumed_at "
                     "FROM approvals WHERE req_id=?", (req_id,)).fetchone()
    if row is None:
        raise LookupError("unknown request")
    return row


def status(db: log.DB, req_id: str, now: int) -> str:
    _text(ID_RE, req_id)
    _clock(now)
    _init(db)
    row = _row(db, req_id)
    if row[7] is not None:
        return "CONSUMED"
    if row[4] == "DENY":
        return "DENIED"
    if now >= row[2]:
        return "EXPIRED"
    if row[4] == "APPROVE":
        return "APPROVED"
    return "PENDING"


def decide(db: log.DB, req_id: str, approver: str, decision: str, now: int,
           approvers: frozenset[str] | set[str], alarm: Callable[[str], None]) -> str:
    _text(ID_RE, req_id)
    _text(NAME_RE, approver)
    _clock(now)
    if decision not in DECISIONS:
        raise ValueError("invalid decision")
    if re.split(r"[._-]", approver, maxsplit=1)[0] in BLOCKED_ROLES or approver not in approvers:
        raise PermissionError("not an approver")
    with db:
        db.execute("BEGIN IMMEDIATE")
        _init(db)
        row = _row(db, req_id)
        if approver == row[1]:
            raise PermissionError("requester cannot approve")
        if row[4] is not None:
            raise ValueError("decided already")
        if now < row[3] or now >= row[2]:
            raise ValueError("expired")
        db.execute("UPDATE approvals SET decision=?,approver=?,decided_at=? "
                   "WHERE req_id=? AND decision IS NULL", (decision, approver, now, req_id))
        _log(db, req_id, now, approver, DECISIONS[decision])
    if decision == "DENY":
        alarm("APPROVAL_DENIED")
    return DECISIONS[decision]


def allowed(db: log.DB, req_id: str, action: str, now: int, *,
            site: str | None = None, revision: int | None = None) -> bool:
    _text(ID_RE, req_id)
    _clock(now)
    _init(db)
    row = _row(db, req_id)
    if site is not None and row[5] != site:
        return False
    if revision is not None and row[6] != revision:
        return False
    return (row[4] == "APPROVE" and row[7] is None
            and row[3] <= now < row[2] and row[0] == action)


def consume(db: log.DB, req_id: str, action: str, actor: str, now: int, *,
            site: str | None = None, revision: int | None = None) -> bool:
    """Atomically verify and consume a single-use approval token."""
    _text(ID_RE, req_id)
    _text(NAME_RE, actor)
    _clock(now)
    with db:
        db.execute("BEGIN IMMEDIATE")
        _init(db)
        row = _row(db, req_id)
        if row[1] != actor:
            return False
        if not allowed(db, req_id, action, now, site=site, revision=revision):
            return False
        cur = db.execute("UPDATE approvals SET consumed_at=? "
                         "WHERE req_id=? AND decision='APPROVE' AND consumed_at IS NULL",
                         (now, req_id))
        if cur.rowcount != 1:
            return False
        _log(db, req_id, now, actor, "CONSUMED")
        return True


def overdue(db: log.DB, now: int, deadline: int) -> int:
    _clock(now)
    if type(deadline) is not int or deadline < 0:
        raise ValueError("invalid deadline")
    _init(db)
    return int(
        db.execute(
            "SELECT count(*) FROM approvals WHERE decision IS NULL "
            "AND consumed_at IS NULL AND expires > ? AND ? - requested_at > ?",
            (now, now, deadline),
        ).fetchone()[0]
    )


def watch_queue(db: log.DB, now: int, deadline: int,
                alarm: Callable[[str], None]) -> int:
    count = overdue(db, now, deadline)
    if count:
        alarm("APPROVAL_QUEUE_STALLED")
    return count
