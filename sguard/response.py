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
