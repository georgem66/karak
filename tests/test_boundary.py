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
