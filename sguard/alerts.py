from collections.abc import Callable

from sguard import boundary
from sguard import ledger as log


def notified(db: log.DB, ticket: int, code: str = "NOTICE") -> bool:
    rows = db.execute("SELECT dest FROM alerts JOIN facts USING(seq) "
                      "WHERE ticket=? AND code=? AND state='ACK'", (ticket, code))
    return {r[0] for r in rows} == set(log.routes(log.case(db, ticket)["point"]))


def deliver(db: log.DB, now: int, send: Callable, alarm: Callable) -> bool:
    item = db.execute("SELECT seq,dest,attempts,ticket,point,tag,code,ts FROM alerts "
                      "JOIN facts USING(seq) JOIN cases ON cases.id=facts.ticket "
                      "WHERE state='PENDING' AND due<=? ORDER BY due,seq,dest LIMIT 1",
                      (now,)).fetchone()
    if item is None:
        return False
    seq, dest, attempts, ticket, point, tag, code, at = item
    key = f"lab:{seq}:{dest}"
    data = dict(id=key, ticket=ticket, point=point, tag=tag, code=code, at=at)
    if send(dest, boundary.clean(dest, data)) != key:
        raise ValueError("receipt")
    with db:
        db.execute("UPDATE alerts SET state='ACK' WHERE seq=? AND dest=?", (seq, dest))
    return True
