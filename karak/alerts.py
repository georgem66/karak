from collections.abc import Callable

import httpx

from karak import boundary
from karak import ledger as log


def notified(db: log.DB, ticket: int, code: str = "NOTICE") -> bool:
    rows = db.execute("SELECT dest FROM alerts JOIN facts USING(seq) "
                      "WHERE ticket=? AND code=? AND state='ACK'", (ticket, code))
    return {r[0] for r in rows} == set(log.routes(log.case(db, ticket)["point"]))


def deliver(db: log.DB, now: int, send: Callable, alarm: Callable) -> bool:
    with db:
        db.execute("BEGIN IMMEDIATE")
        item = db.execute("SELECT seq,dest,attempts,ticket,point,tag,code,ts FROM alerts "
                          "JOIN facts USING(seq) JOIN cases ON cases.id=facts.ticket "
                          "WHERE state='PENDING' AND due<=? ORDER BY due,seq,dest LIMIT 1",
                          (now,)).fetchone()
        if item is None:
            return False
        seq, dest, attempts, ticket, point, tag, code, at = item
        cur = db.execute("UPDATE alerts SET state='IN_FLIGHT' "
                         "WHERE seq=? AND dest=? AND state='PENDING'", (seq, dest))
        if cur.rowcount != 1:
            return False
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
        db.execute("BEGIN IMMEDIATE")
        db.execute("UPDATE alerts SET state=?,due=?,attempts=attempts+1 "
                   "WHERE seq=? AND dest=?", (state, due, seq, dest))
    if dead:
        alarm(f"ALERT_DEAD:{dest}")
    return True


def sender(routes: dict[str, tuple[str, httpx.Client]]) -> Callable:
    fixed = dict(routes)
    for url, _ in fixed.values():
        parsed = httpx.URL(url)
        if (parsed.scheme != "https" or parsed.host != "127.0.0.1" or parsed.userinfo
                or parsed.query or parsed.fragment or parsed.path != "/inbox"):
            raise ValueError("route")

    def send(dest: str, data: dict) -> str:
        if dest not in fixed:
            raise ValueError("unbound")
        data = boundary.clean(dest, data)
        url, client = fixed[dest]
        try:
            response = client.post(url, json=data, timeout=2.0, follow_redirects=False,
                                   headers={"Idempotency-Key": data["id"]})
            response.raise_for_status()
            reply = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OSError("delivery") from exc
        return reply["receipt"] if type(reply) is dict and set(reply) == {"receipt"} else ""
    return send
