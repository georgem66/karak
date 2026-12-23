from dataclasses import dataclass

REQUIRED = frozenset({"source", "secrets", "dependencies", "origin", "config", "image"})


@dataclass(frozen=True)
class Finding:
    source: str
    revision: str
    build: str
    seen: int
    state: str


def release(revision: str, build: str, items: tuple[Finding, ...], now: int, ttl: int) -> str:
    if (not revision or not build or type(now) is not int or type(ttl) is not int or ttl <= 0
            or len(items) != len(REQUIRED) or {x.source for x in items} != REQUIRED):
        return "HOLD"
    clean = all(type(x.seen) is int and 0 <= x.seen <= now <= x.seen + ttl
                and x.revision == revision and x.build == build and x.state == "CLEAR"
                for x in items)
    return "REVIEW" if clean else "HOLD"


def triage(applicability: str, active_exploitation: bool, fresh: bool) -> tuple[str, str]:
    if fresh is not True or type(active_exploitation) is not bool:
        return "HOLD", "CHECK"
    if applicability == "NOT_AFFECTED":
        return "REVIEW", "RECORD"
    if applicability == "MATCH":
        return "HOLD", "URGENT" if active_exploitation else "REMEDIATE"
    return "HOLD", "CHECK"


import sqlite3
from collections.abc import Callable
from sguard import ledger


def admission(db: ledger.DB, event: str, revision: str, build: str, reports: tuple[Finding, ...],
              advisory: tuple[str, bool, bool], now: int, ttl: int,
              request_review: Callable, alarm: Callable) -> str:
    decision, reason = triage(*advisory)
    if release(revision, build, reports, now, ttl) == "REVIEW" and decision == "REVIEW":
        request_review(build)
        return "REVIEW"
    if reason == "RECORD":
        reason = "CHECK"
    try:
        ledger.notice(db, "desk", "gap" if reason == "CHECK" else "signal", event, now)
    except sqlite3.Error:
        alarm("LOCAL_STORE_DOWN")
    return reason
