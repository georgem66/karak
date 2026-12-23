from dataclasses import dataclass

from sguard import ledger as log


@dataclass(frozen=True)
class Term:
    holder: str
    epoch: int


def claim(db: log.DB, holder: str, now: int) -> Term:
    if holder not in {"primary", "standby"} or type(now) is not int or now < 0:
        raise PermissionError("identity or clock")
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS command(id INTEGER PRIMARY KEY CHECK(id=1), "
                   "holder TEXT, epoch INTEGER, since INTEGER, until_ts INTEGER)")
        last = db.execute("SELECT epoch,until_ts FROM command WHERE id=1").fetchone()
        if last and now < last[1]:
            raise PermissionError("active term")
        term = Term(holder, last[0] + 1 if last else 1)
        db.execute("INSERT OR REPLACE INTO command VALUES(1,?,?,?,?)",
                   (holder, term.epoch, now, now + 30))
    db.local_term = term
    return term


def check(db: log.DB, term: Term, now: int) -> None:
    row = db.execute("SELECT holder,epoch,since,until_ts FROM command WHERE id=1").fetchone()
    if (not row or type(now) is not int or (term.holder, term.epoch) != tuple(row[:2])
            or not row[2] <= now < row[3]):
        raise PermissionError("stale command")


def current(db: log.DB, now: int) -> Term:
    term = db.local_term
    if term is None:
        return claim(db, "primary", now)
    if type(term) is not Term:
        raise PermissionError("invalid term")
    row = db.execute("SELECT holder,epoch,until_ts FROM command WHERE id=1").fetchone()
    if not row or tuple(row[:2]) != (term.holder, term.epoch):
        raise PermissionError("superseded leader")
    if type(now) is int and now >= row[2]:
        return claim(db, term.holder, now)
    check(db, term, now)
    return term


@dataclass(frozen=True)
class Receipt:
    ticket: int
    event: str
    revision: int
    issuer: str
    observed: int


def corroborated(db: log.DB, ticket: int, receipts: tuple[Receipt, ...], now: int) -> bool:
    row = log.case(db, ticket)
    if row["tag"] not in {"export", "signal"} or len(receipts) != 2:
        return False
    return (type(now) is int and all(
        type(r) is Receipt and type(r.ticket) is int and r.ticket == ticket
        and r.event == row["event"] and type(r.revision) is int and r.revision == 1
        and type(r.observed) is int and row["opened"] <= r.observed <= now <= r.observed + 30
        for r in receipts)
        and {r.issuer for r in receipts} == {"audit", "witness"}
        and receipts[0].revision == receipts[1].revision)


def declare(db: log.DB, term: Term, ticket: int, now: int) -> bool:
    with db:
        db.execute("BEGIN IMMEDIATE")
        check(db, term, now)
        row = log.case(db, ticket)
        if row["phase"] != "NOTICE" or now < row["opened"]:
            return False
        db.execute("CREATE TABLE IF NOT EXISTS declarations(ticket INTEGER PRIMARY KEY, "
                   "epoch INTEGER, previous INTEGER)")
        previous = None
        if (row["point"], row["tag"]) == ("reports", "export"):
            prior = db.execute("SELECT id FROM cases WHERE id<? AND point='reports' "
                               "AND tag='export' AND phase!='NOTICE' ORDER BY id DESC LIMIT 1",
                               (ticket,)).fetchone()
            previous = prior[0] if prior else None
            active = db.execute("SELECT id FROM cases WHERE id<? AND point='reports' "
                                "AND tag='export' AND phase IN "
                                "('OPEN','SCOPED','HELD','APPLIED','VERIFY','WATCH')", (ticket,))
            for old, in active.fetchall():
                db.execute("UPDATE cases SET phase='SUPERSEDED' WHERE id=?", (old,))
                log.record(db, old, now, "leader", "REPLACED")
        db.execute("INSERT INTO declarations VALUES(?,?,?)", (ticket, term.epoch, previous))
        db.execute("UPDATE cases SET phase='OPEN' WHERE id=?", (ticket,))
        log.record(db, ticket, now, "leader", "OPEN", True)
        return True
