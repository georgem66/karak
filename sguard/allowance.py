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
