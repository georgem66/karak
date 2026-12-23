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


def test_publish() -> None:
    with closing(ledger.open_db()) as db:
        item = endpoint()
        effects, alarms = [], []
        def request(approval, actual, fresh, event):
            return ports.publish(db, approval, actual, fresh, event, 4,
                                 effects.append, alarms.append)
        assert request(item, item, True, "1" * 32) == "APPROVED_PATH"
        assert not db.wake.is_set()
        drift = replace(item, audience="public")
        assert request(item, drift, True, "2" * 32) == "HOLD"
        assert db.wake.is_set() and ledger.case(db, 1)["point"] == "uplink"
        db.wake.clear()
        assert request(item, drift, True, "2" * 32) == "HOLD"
        assert not db.wake.is_set()
        assert request(item, item, False, "3" * 32) == "HOLD"
        assert request(None, item, True, "4" * 32) == "HOLD"
        assert effects == [item] and not alarms
        assert ledger.case(db, 2)["tag"] == "gap"


def test_report_change() -> None:
    from sguard import team
    item = endpoint()
    registry = {"a": item}
    published = {"a": replace(item, audience="public")}
    with closing(ledger.open_db()) as db:
        calls, alarms = [], []
        def worker(frame):
            calls.append(frame["role"])
            return team.select(frame)
        assert ports.report_change(db, registry, registry, registry, {}, 1, alarms.append) == {}
        assert not calls and not db.wake.is_set()
        ids = {"a": "a" * 32}
        assert ports.report_change(db, registry, registry, published, ids, 2, alarms.append) == {
            "a": "ROUTE_DRIFT"}
        assert db.wake.is_set()
        assert team.step(db, 2, {}, True, lambda: 200, alarms.append, {}, worker) == {1: "OPERATOR"}
        assert calls[0] == "leader" and not alarms
        assert ledger.case(db, 1)["tag"] == "signal"
        assert "DENY_ACTIVE" not in [r[-1] for r in ledger.feed(db, 1)]
