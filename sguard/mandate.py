from dataclasses import dataclass


@dataclass(frozen=True)
class Operation:
    org: str
    job: str
    principal: str
    verb: str
    target: str
    destination: str
    purpose: str
    policy: int


@dataclass(frozen=True)
class Permit:
    operation: Operation
    expires: int


def permitted(op: Operation, permit: Permit, now: int, revoked: set[str]) -> bool:
    if type(op) is not Operation or type(permit) is not Permit:
        return False
    if type(permit.operation) is not Operation or type(permit.operation.policy) is not int:
        return False
    if type(now) is not int or type(permit.expires) is not int or not 0 <= now < permit.expires:
        return False
    if type(op.policy) is not int or op.policy != 10 or op != permit.operation:
        return False
    return (op.org == "a" and type(op.job) is str and bool(op.job) and op.job not in revoked
            and op.principal in {"user", "agent", "child", "leader"}
            and (op.verb, op.target, op.destination, op.purpose)
            == ("read", "summary", "desk", "review"))


from collections.abc import Callable
from uuid import uuid4
import sqlite3
from sguard import ledger


def dispatch(db: ledger.DB, op: Operation, permit: Permit, now: int, revoked: set[str],
             effect: Callable, alarm: Callable) -> bool:
    if permitted(op, permit, now, revoked):
        effect("summary")
        return True
    if type(permit) is Permit and type(permit.operation) is Operation:
        revoked.add(permit.operation.job)
    try:
        ledger.notice(db, "desk", "denial", uuid4().hex, now)
    except sqlite3.Error:
        alarm("LOCAL_STORE_DOWN")
    return False


from dataclasses import replace


def leader_request(db: ledger.DB, op: Operation, permit: Permit, now: int, revoked: set[str],
                   effect: Callable, alarm: Callable) -> bool:
    bound = op if op.principal == "leader" else replace(op, principal="invalid")
    return dispatch(db, bound, permit, now, revoked, effect, alarm)
