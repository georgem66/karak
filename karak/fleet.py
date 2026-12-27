import re
from dataclasses import dataclass

DOMAINS = frozenset({"identity", "network", "host", "web", "cloud", "workload",
                     "data", "supply", "agent", "saas", "recovery", "control"})


def inventory(scope: dict, exclusions: dict) -> set[tuple[str, str]]:
    if set(scope) != DOMAINS or set(exclusions) != {k for k, v in scope.items() if not v}:
        raise ValueError("missing scope decision")
    if any(not isinstance(s, str) or not s.strip() for s in exclusions.values()):
        raise ValueError("missing approval")
    result = set()
    for kind, assets in scope.items():
        if (type(assets) is not list or any(type(a) is not str or not re.fullmatch(
                "[a-z0-9][a-z0-9.-]{0,62}", a) for a in assets) or len(set(assets)) != len(assets)):
            raise ValueError("invalid asset")
        result.update((kind, asset) for asset in assets)
    if not result:
        raise ValueError("empty inventory")
    return result


@dataclass(frozen=True)
class Proof:
    revision: str
    seen: int
    blocked: bool
    effects: int
    healthy: bool
    notified: bool
    rollback: bool
    independent: bool


def evidence(expected: dict, proofs: dict, now: int, ttl: int) -> set:
    if not expected or type(now) is not int or type(ttl) is not int or ttl <= 0:
        raise ValueError("unknown coverage")
    gaps = set(expected) ^ set(proofs)
    for key in set(expected) & set(proofs):
        p = proofs[key]
        if (type(p) is not Proof or not expected[key] or p.revision != expected[key]
                or type(p.seen) is not int or not 0 <= now - p.seen <= ttl
                or type(p.effects) is not int or p.effects != 0
                or not all(v is True for v in (p.blocked, p.healthy, p.notified,
                                               p.rollback, p.independent))):
            gaps.add(key)
    return gaps


def report(scope: dict, exclusions: dict, revisions: dict, proofs: dict,
           now: int, ttl: int) -> dict:
    assets = inventory(scope, exclusions)
    if assets != set(revisions):
        raise ValueError("inventory mismatch")
    missing = evidence(revisions, proofs, now, ttl)
    return {"decision": "HOLD" if missing else "REVIEW", "required": len(assets),
            "proven": len(assets - missing), "missing": sorted(missing),
            "exclusions": sorted(exclusions)}
