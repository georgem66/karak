from dataclasses import asdict

import pytest

from sguard import timing, watch


def series(route="web:reports"):
    sample = watch.Trace(0, 10, 100, 1000, 5000, 0, 0, True)
    return {profile: [dict(asdict(sample), id=f"{route}-{profile}-{i}",
                           evidence=f"receipt-{route}-{profile}-{i}") for i in range(1000)]
            for profile in ("normal", "peak", "degraded")}


def test_measure() -> None:
    data = series()
    seen, refs = set(), set()
    assert timing.measure(data, seen, refs)["peak", "decision"] == (10, 10, 10, 10)
    assert len(seen) == len(refs) == 3000
    with pytest.raises(ValueError):
        timing.measure(data, seen, refs)
    for key, value in (("decision", 11), ("retries", 1), ("normal", False), ("dispatch", None)):
        bad = series()
        bad["degraded"][-1][key] = value
        with pytest.raises(ValueError):
            timing.measure(bad, set(), set())
    del data["peak"]
    with pytest.raises(ValueError):
        timing.measure(data, set(), set())


def test_reconcile() -> None:
    scope = {"scope": "s1", "candidate": "R5", "policy": "p7"}
    required = {"web:reports", "api:payroll"}
    packets = {r: dict(scope, route=r, profiles=series(r)) for r in required}
    assert set(timing.reconcile(required, scope, packets)) == required
    for bad in ({}, {"web:reports": packets["web:reports"]},
                dict(packets, extra={}),
                {**packets, "web:reports": dict(packets["web:reports"], candidate="old")},
                {**packets, "web:reports": dict(packets["api:payroll"], route="web:reports")}):
        with pytest.raises(ValueError):
            timing.reconcile(required, scope, bad)
    with pytest.raises(ValueError):
        timing.reconcile(set(), scope, {})
