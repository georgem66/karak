import json
from contextlib import closing

from sguard import alerts, edge, leader, ledger, response, runtime


def run() -> dict:
    effects, alarms, inbox = [], [], set()
    def receive(dest: str, msg: dict) -> str:
        inbox.add((dest, msg["id"]))
        return msg["id"]
    with closing(ledger.open_db()) as db:
        response.baseline(db)
        with db:
            db.execute("UPDATE config SET enabled=1,rev=2 WHERE feature='export'")
        code = edge.protect(db, edge.Call("reader", "POST", "/export"), 10,
                            lambda: effects.append(1), alarms.append)
        if not leader.declare(db, leader.claim(db, "primary", 10), 1, 10):
            raise RuntimeError("no declaration")
        def probe() -> int:
            return 200 if response.service_allows(db, "summary") else 503
        for ts in range(10, 76, 5):
            while alerts.deliver(db, ts, receive, alarms.append):
                pass
            runtime.tick(db, ts, {1: response.Grant(1, 2, 20)}, True, probe, alarms.append)
        owner = leader.Release(1, 3, 75, "service-owner", "NO_LOSS")
        if not leader.close(db, leader.current(db, 75), 1, 75, owner, True):
            raise RuntimeError("no closure")
        while alerts.deliver(db, 75, receive, alarms.append):
            pass
        if alarms:
            raise RuntimeError("drill alarm")
        reviewers = [r[2] for r in ledger.feed(db, 1) if r[3] == "PASS"]
        return dict(denied=code, effects=len(effects), revision=response.setting(db)[1],
                    receipts=len(inbox), reviews=reviewers, phase=ledger.case(db, 1)["phase"])


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True))
