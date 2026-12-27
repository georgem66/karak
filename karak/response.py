from dataclasses import dataclass

from karak import alerts, edge
from karak import ledger as log


def move(db: log.DB, ticket: int, start: str, end: str, actor: str,
         code: str, now: int, *, page: bool = False) -> str:
    cur = db.execute("UPDATE cases SET phase=? WHERE id=? AND phase=? "
                     "AND ? >= (SELECT max(ts) FROM facts WHERE ticket=?)",
                     (end, ticket, start, now, ticket))
    if cur.rowcount != 1:
        raise ValueError("stale step")
    log.record(db, ticket, now, actor, code, page)
    return end


def scope(db: log.DB, ticket: int, now: int) -> str:
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = log.case(db, ticket)
        if (row["point"], row["tag"]) != ("reports", "export"):
            return move(db, ticket, "OPEN", "OPERATOR", "triage", "NO_RUNBOOK", now, page=True)
        return move(db, ticket, "OPEN", "SCOPED", "triage", "EXPORT_RULE", now)


def contain(db: log.DB, ticket: int, now: int) -> str:
    with db:
        db.execute("BEGIN IMMEDIATE")
        if (edge.permit(edge.Call("reader", "POST", "/export"))
                or not edge.permit(edge.Call("reader", "GET", "/summary"))):
            return move(db, ticket, "SCOPED", "OPERATOR", "control", "UNPROVEN", now, page=True)
        return move(db, ticket, "SCOPED", "HELD", "control", "DENY_ACTIVE", now)


def baseline(db: log.DB) -> None:
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS config(feature TEXT PRIMARY KEY, "
                   "enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), rev INTEGER NOT NULL)")
        db.execute("INSERT OR IGNORE INTO config VALUES('export',0,1)")


def setting(db: log.DB) -> tuple[int, int]:
    row = db.execute("SELECT enabled,rev FROM config WHERE feature='export'").fetchone()
    if row is None:
        raise ValueError("missing target")
    return row[0], row[1]


def service_allows(db: log.DB, operation: str) -> bool:
    return operation == "summary" or (operation == "export" and setting(db)[0] == 1)


@dataclass(frozen=True)
class Grant:
    ticket: int
    rev: int
    expires: int


def repair(db: log.DB, ticket: int, now: int, grant: Grant | None) -> str:
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = log.case(db, ticket)
        if row["phase"] != "HELD" or not 0 <= now - row["opened"] <= 120:
            raise ValueError("not held or stale")
        if db.execute("SELECT 1 FROM cases WHERE point='reports' AND tag='export' AND id>?",
                      (ticket,)).fetchone():
            raise ValueError("newer event")
        enabled, rev = setting(db)
        if enabled:
            if (type(grant) is not Grant or type(grant.expires) is not int
                    or type(grant.ticket) is not int or type(grant.rev) is not int
                    or grant.ticket != ticket or grant.rev != rev or now >= grant.expires):
                raise PermissionError("operator grant")
            changed = db.execute("UPDATE config SET enabled=0,rev=rev+1 WHERE feature='export' "
                                 "AND enabled=1 AND rev=?", (rev,))
            if changed.rowcount != 1:
                raise ValueError("drift")
            rev += 1
        if setting(db) != (0, rev):
            raise ValueError("readback")
        db.execute("UPDATE cases SET rev=? WHERE id=?", (rev, ticket))
        return move(db, ticket, "HELD", "APPLIED", "repair",
                    "EXPORT_OFF" if enabled else "NO_CHANGE", now)


def complete(db: log.DB, ticket: int) -> bool:
    rows = db.execute(
        "SELECT actor, "
        "SUM(CASE WHEN code='ASSIGNED' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN code='RETURNED' THEN 1 ELSE 0 END) "
        "FROM facts WHERE ticket=? AND code IN ('ASSIGNED','RETURNED') GROUP BY actor",
        (ticket,),
    ).fetchall()
    return all(assigned == returned for _, assigned, returned in rows)


def seal(db: log.DB, ticket: int, now: int) -> str:
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = log.case(db, ticket)
        if (row["phase"] != "APPLIED" or not alerts.notified(db, ticket)
                or not alerts.notified(db, ticket, "OPEN")):
            raise ValueError("incomplete response")
        if not complete(db, ticket):
            raise ValueError("incomplete assignment")
        if setting(db) != (0, row["rev"]):
            raise ValueError("revision changed")
        db.execute("UPDATE cases SET sealed=? WHERE id=?", (now, ticket))
        return move(db, ticket, "APPLIED", "VERIFY", "coordinator", "SEALED", now)
