from dataclasses import replace
from contextlib import closing

from sguard import ledger, ports


def endpoint():
    return ports.Binding("site1", "node1", "ns1", "TCP", "IPv4", "private-a",
                         8443, "svc1", "build1", "staff", "route1", "rev1")


def test_matches() -> None:
    item = endpoint()
    assert ports.matches(item, item)
    for field, other in (("site", "site2"), ("asset", "node2"), ("space", "ns2"),
                         ("protocol", "UDP"), ("family", "IPv6"), ("interface", "all"),
                         ("port", 8444), ("service", "other"), ("build", "old"),
                         ("audience", "public"), ("route", "proxy"), ("policy", "rev2")):
        assert not ports.matches(item, replace(item, **{field: other}))
    for port in (0, -1, 65536, True):
        bad = replace(item, port=port)
        assert not ports.matches(bad, bad)
    assert not ports.matches(None, item)


def test_differences() -> None:
    item = endpoint()
    pair = {"a": item}
    assert ports.differences(pair, pair, pair) == {}
    widened = {"a": replace(item, audience="public")}
    assert ports.differences(pair, pair, widened) == {"a": "ROUTE_DRIFT"}
    assert ports.differences(pair, widened, pair) == {"a": "BIND_DRIFT"}
    assert ports.differences(pair, {}, pair) == {"a": "MISSING"}
    assert ports.differences(pair, pair, {}) == {"a": "UNKNOWN"}
    assert ports.differences({}, {}, pair) == {"a": "UNAPPROVED"}
    assert ports.differences({}, pair, {}) == {"a": "UNAPPROVED"}
    assert ports.differences(pair, None, pair) == {"*": "FEED_GAP"}
