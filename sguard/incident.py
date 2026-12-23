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
