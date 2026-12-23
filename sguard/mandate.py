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
