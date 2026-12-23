from collections.abc import Callable
from sguard import ledger, mandate, watch


PROFILE = frozenset({("START", "agent"), ("agent", "agent"),
                     ("START", "user"), ("START", "child")})


def request(db: ledger.DB, op: mandate.Operation, grant: mandate.Permit, now: int,
            event: str, effect: Callable, alarm: Callable) -> str:
    root = grant.operation
    family = (root.org, root.job)
    permitted = mandate.permitted(op, grant, now, set())
    code = root.principal if permitted else "denied"
    return watch.intercept(db, family, code, permitted, PROFILE, event, now,
                           lambda _: effect("summary"), alarm)


import asyncio
from sguard import team


async def first_signal(db: ledger.DB, effect: Callable, alarm: Callable) -> tuple:
    ready, stop, received = asyncio.Event(), asyncio.Event(), asyncio.Event()
    roles = []
    def worker(frame: dict) -> str:
        roles.append(frame["role"])
        return team.select(frame)
    def send(job: str, principal: str, seq: int) -> str:
        op = mandate.Operation("a", job, principal, "read", "summary", "desk", "review", 10)
        return request(db, op, mandate.Permit(op, 50), 10, f"{seq:032x}", effect, alarm)
    listener = asyncio.create_task(team.listen(db, ready, stop, lambda: 10,
                                               lambda: True, lambda: 200, alarm, worker,
                                               settled=received))
    try:
        await asyncio.wait_for(ready.wait(), 1)
        normal = send("case7", "agent", 1)
        if db.wake.is_set() or roles:
            raise RuntimeError("routine inference")
        first = send("case7", "child", 2)
        if not db.wake.is_set() or roles:
            raise RuntimeError("first event did not signal before the retry")
        retry = send("case7", "agent", 3)
        other = send("case8", "agent", 4)
        await asyncio.wait_for(received.wait(), 1)
        if roles[0] != "leader" or listener.done():
            raise RuntimeError("unexpected listener state")
        return normal, first, retry, other
    finally:
        stop.set()
        db.wake.set()
        await asyncio.wait_for(listener, 1)


from dataclasses import replace


def offline(db: ledger.DB, effect: Callable, alarm: Callable) -> tuple:
    op = mandate.Operation("a", "root7", "agent", "read", "summary", "desk", "review", 10)
    grant = mandate.Permit(op, 50)
    bad = replace(op, target="other")
    first = request(db, bad, grant, 5, "1" * 32, effect, alarm)
    def failed(frame: dict) -> str:
        if frame["role"] == "leader":
            raise TimeoutError("private-model-error")
        return team.select(frame)
    team.step(db, 5, {}, True, lambda: 200, alarm, {}, failed)
    retry = request(db, op, grant, 6, "2" * 32, effect, alarm)
    other = replace(op, job="root8")
    normal = request(db, other, mandate.Permit(other, 50), 6, "3" * 32, effect, alarm)
    return first, retry, normal


import json
from contextlib import closing


def demonstrate() -> dict:
    effects, alarms = [], []
    with closing(ledger.open_db()) as first:
        outcomes = asyncio.run(first_signal(first, effects.append, alarms.append))
    with closing(ledger.open_db()) as second:
        outage = offline(second, effects.append, alarms.append)
    return {"first_signal": list(outcomes), "model_timeout": list(outage),
            "allowed_summaries": effects.count("summary"), "alarms": alarms}


if __name__ == "__main__":
    print(json.dumps(demonstrate(), sort_keys=True))
