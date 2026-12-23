import re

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
