import pytest

from sguard import boundary


def test_clean() -> None:
    safe = dict(id="lab:9:soc", ticket=7, point="reports", tag="export", code="NOTICE", at=4)
    copy = boundary.clean("soc", safe)
    assert copy == safe and copy is not safe
    for bad in (dict(safe, file="MARKER"), dict(safe, point="MARKER"),
                dict(safe, code=["MARKER"]), dict(safe, at=False), dict(safe, id="MARKER")):
        with pytest.raises(ValueError):
            boundary.clean("soc", bad)


def test_egress() -> None:
    sent = []
    for actor in ("leader", "triage", "repair", "integrity", "reader", None):
        for channel in ("export", "model", "upload", "storage", "tool", "clipboard", "log"):
            assert not boundary.egress(actor, channel, sent.append)
    assert not boundary.egress("leader", "status", sent.append)
    assert not sent
    assert boundary.egress("service", "status", sent.append)
    assert sent == [b"ok"]
