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
    try:
        good = send(dest, boundary.clean(dest, data)) == key
    except (OSError, ValueError):
        good = False
    delays = (1, 5, 20)
    dead = not good and attempts >= len(delays)
    state = "ACK" if good else "DEAD" if dead else "PENDING"
    due = now if good or dead else now + delays[attempts]
    with db:
        db.execute("UPDATE alerts SET state=?,due=?,attempts=attempts+1 "
                   "WHERE seq=? AND dest=?", (state, due, seq, dest))
    if dead:
        alarm(f"ALERT_DEAD:{dest}")
    return True
