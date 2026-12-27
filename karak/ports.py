import sqlite3
from collections.abc import Callable
from dataclasses import dataclass

from karak import ledger


@dataclass(frozen=True)
class Binding:
    site: str
    asset: str
    space: str
    protocol: str
    family: str
    interface: str
    port: int
    service: str
    build: str
    audience: str
    route: str
    policy: str


def valid(value: Binding | None) -> bool:
    if type(value) is not Binding or type(value.port) is not int:
        return False
    tags = (value.site, value.asset, value.space, value.interface, value.service,
            value.build, value.audience, value.route, value.policy)
    return (1 <= value.port <= 65535 and value.protocol in ("TCP", "UDP")
            and value.family in ("IPv4", "IPv6")
            and all(type(t) is str and t and t == t.strip() for t in tags))


def matches(expected: Binding | None, actual: Binding) -> bool:
    return valid(expected) and valid(actual) and actual == expected


def differences(required: dict, host: dict | None, edge: dict | None) -> dict:
    if type(required) is not dict or type(host) is not dict or type(edge) is not dict:
        return {"*": "FEED_GAP"}
    issues = {}
    for alias in sorted(set(required) | set(host) | set(edge)):
        if alias not in required:
            issues[alias] = "UNAPPROVED"
        elif alias not in host:
            issues[alias] = "MISSING"
        elif not matches(required[alias], host[alias]):
            issues[alias] = "BIND_DRIFT"
        elif alias not in edge:
            issues[alias] = "UNKNOWN"
        elif not matches(required[alias], edge[alias]):
            issues[alias] = "ROUTE_DRIFT"
    return issues


def publish(db: ledger.DB, approval: Binding | None, actual: Binding,
            fresh: bool, event: str, now: int, effect: Callable,
            alarm: Callable) -> str:
    if fresh is True and matches(approval, actual):
        effect(actual)
        return "APPROVED_PATH"
    try:
        tag = "denial" if fresh is True else "gap"
        ledger.notice(db, "uplink", tag, event, now)
    except (ValueError, sqlite3.Error):
        alarm("PORT_CONTROL_GAP")
    return "HOLD"


def report_change(db: ledger.DB, required: dict, host: dict | None, edge: dict | None,
                  ids: dict, now: int, alarm: Callable) -> dict:
    issues = differences(required, host, edge)
    if set(ids) != set(issues) or len(set(ids.values())) != len(ids):
        alarm("PORT_CONTROL_GAP")
        raise ValueError("unbound observation")
    created_any = False
    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            for alias, issue in issues.items():
                tag = "gap" if issue in {"MISSING", "UNKNOWN", "FEED_GAP"} else "signal"
                _, created = ledger.enqueue(db, "uplink", tag, ids[alias], now)
                created_any = created_any or created
    except (ValueError, sqlite3.Error):
        alarm("PORT_CONTROL_GAP")
        raise
    if created_any:
        db.wake.set()
    return issues
