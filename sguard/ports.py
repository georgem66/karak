from dataclasses import dataclass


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
    if any(type(v) is not dict for v in (required, host, edge)):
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
