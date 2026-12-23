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
