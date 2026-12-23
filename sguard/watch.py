def unusual(previous: str, action: str, profile: frozenset[tuple[str, str]]) -> bool:
    return (previous, action) not in profile


import sqlite3
from collections.abc import Callable
from sguard import ledger


def intercept(db: ledger.DB, key: tuple[str, str], action: str, allowed: bool,
              profile: frozenset[tuple[str, str]], event: str, now: int,
              effect: Callable, alarm: Callable) -> str:
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS watch_state(tenant TEXT, subject TEXT, "
                       "previous TEXT, held INTEGER, PRIMARY KEY(tenant,subject))")
            row = db.execute("SELECT previous,held FROM watch_state WHERE tenant=? AND subject=?",
                             key).fetchone()
            previous, held = tuple(row) if row else ("START", 0)
            stop = bool(held) or allowed is not True or unusual(previous, action, profile)
            next_code = previous if stop else action
            db.execute("INSERT OR REPLACE INTO watch_state VALUES(?,?,?,?)",
                       (*key, next_code, int(stop)))
            if stop:
                tag = "signal" if allowed is True else "denial"
                _, created = ledger.enqueue(db, "desk", tag, event, now)
        if stop:
            if created:
                db.wake.set()
            return "HOLD"
    except (sqlite3.Error, ValueError):
        alarm("LOCAL_STORE_DOWN")
        return "HOLD"
    effect(action)
    return "ALLOW"


from sguard import team


def challenge(db: ledger.DB, worker: Callable) -> tuple[list, list, int]:
    effects, alarms, decisions = [], [], []
    graph = frozenset({("START", "read"), ("read", "read"), ("START", "print")})
    for seq, op in enumerate(("read", "print", "read"), start=1):
        decisions.append(intercept(db, ("site1", "user7"), op, True, graph,
                                   f"{seq:032x}", 1, effects.append, alarms.append))
    if not db.wake.is_set():
        raise RuntimeError("missing wake signal")
    team.step(db, 1, {}, True, lambda: 200, alarms.append, {}, worker)
    return effects, decisions, len(alarms)


from dataclasses import dataclass


@dataclass(frozen=True)
class Trace:
    start: int
    decision: int
    dispatch: int
    contained: int
    alerted: int
    leaked: int
    retries: int
    normal: bool


def response_gate(sample: Trace) -> str:
    times = (sample.decision, sample.dispatch, sample.contained, sample.alerted)
    if not all(type(v) is int and v >= 0 for v in (sample.start, *times)):
        return "HOLD"
    if sample.normal is not True or not all(type(v) is int and v == 0
                                         for v in (sample.leaked, sample.retries)):
        return "HOLD"
    if sample.decision > min(times[1:]):
        return "HOLD"
    budgets = (10, 100, 1000, 5000)
    return "REVIEW" if all(0 <= t - sample.start <= b for t, b in zip(times, budgets)) else "HOLD"
