from sguard import ledger as log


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


from sguard import edge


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
