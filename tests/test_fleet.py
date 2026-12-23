import pytest
from sguard import fleet


def test_inventory() -> None:
    scope = {kind: [kind + "-01"] for kind in fleet.DOMAINS}
    assert len(fleet.inventory(scope, {})) == 12
    scope["cloud"] = []
    with pytest.raises(ValueError):
        fleet.inventory(scope, {})
    assert ("cloud", "cloud-01") not in fleet.inventory(scope, {"cloud": "decision-7"})
    with pytest.raises(ValueError):
        fleet.inventory({}, {})


from dataclasses import replace


def test_evidence() -> None:
    proof = fleet.Proof("R1", 98, True, 0, True, True, True, True)
    assert not fleet.evidence({("web", "web-01"): "R1"}, {("web", "web-01"): proof}, 100, 10)
    for bad in (replace(proof, blocked=False), replace(proof, effects=1),
                replace(proof, revision="R0"), replace(proof, seen=89),
                replace(proof, healthy=False), replace(proof, notified=False),
                replace(proof, rollback=False), replace(proof, independent=False)):
        key = ("web", "web-01")
        assert fleet.evidence({key: "R1"}, {key: bad}, 100, 10) == {key}
    assert fleet.evidence({("host", "a"): "R1"}, {("host", "b"): proof}, 100, 10) == {
        ("host", "a"), ("host", "b")}
