from sguard import ledger


def consume(db: ledger.DB, org: str, subject: str, purpose: str,
            amount: int, ceiling: int) -> bool:
    if not all(type(s) is str and s.strip() for s in (org, subject, purpose)):
        return False
    if not all(type(v) is int and 0 < v < 2**62 for v in (amount, ceiling)):
        return False
    key = (org, subject, purpose)
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS allowance(org TEXT,subject TEXT,purpose TEXT,"
                   "used INTEGER,cap INTEGER,PRIMARY KEY(org,subject,purpose))")
        db.execute("INSERT OR IGNORE INTO allowance VALUES(?,?,?,0,?)", (*key, ceiling))
        updated = db.execute("UPDATE allowance SET used=used+? WHERE org=? AND subject=? "
                             "AND purpose=? AND cap=? AND used<=cap-?",
                             (amount, *key, ceiling, amount))
        return updated.rowcount == 1


from collections.abc import Callable
import sqlite3


def read_allowed(db: ledger.DB, key: tuple[str, str, str], allowed: bool,
                 amount: int, limit: int, now: int, event: str,
                 read: Callable, alarm: Callable) -> bool:
    try:
        accepted = allowed is True and consume(db, *key, amount, limit)
        if not accepted:
            ledger.notice(db, "desk", "denial", event, now)
    except sqlite3.Error:
        alarm("LOCAL_STORE_DOWN")
        return False
    if accepted:
        read(amount)
    return accepted
