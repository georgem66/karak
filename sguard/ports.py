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
