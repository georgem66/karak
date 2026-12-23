from contextlib import closing

import pytest

from sguard import ledger as log
from sguard import sensors


def test_observe() -> None:
    with closing(log.open_db()) as db:
        key = sensors.observe(db, "eve", {"event_type": "alert", "payload": "PRIVATE"},
                              "1" * 32, 8)
        host = sensors.observe(db, "host", {"name": "baseline_diff", "action": "added"},
                               "2" * 32, 9)
        assert log.case(db, key)["point"] == "uplink"
        assert log.case(db, host)["point"] == "desk"
        assert log.case(db, key)["tag"] == "signal"
        assert "PRIVATE" not in "".join(db.iterdump())
        with pytest.raises(ValueError):
            sensors.observe(db, "unbound", {}, "3" * 32, 10)


def test_gaps() -> None:
    required = {"desk": "observe", "reports": "block", "uplink": "block"}
    beats = {"desk": 69, "reports": 100, "extra": 99}
    assert sensors.gaps(required, beats, {}, 100) == {
        "desk": "stale", "reports": "unproven", "uplink": "missing", "extra": "unknown"}
    assert sensors.gaps({"reports": "block"}, {"reports": 70}, {"reports": 99}, 100) == {}
    assert sensors.gaps({"reports": "block"}, {"reports": 101}, {}, 100) == {"reports": "stale"}
    with pytest.raises(ValueError):
        sensors.gaps({}, {}, {}, 100)


def test_raise_gaps() -> None:
    with closing(log.open_db()) as db:
        gaps = {"desk": "stale", "new-device": "unknown"}
        ids = {"desk": "1" * 32, "new-device": "2" * 32}
        tickets = sensors.raise_gaps(db, gaps, ids, 90)
        assert sensors.raise_gaps(db, gaps, ids, 91) == tickets
        assert log.case(db, tickets["new-device"])["point"] == "unknown"
        assert log.case(db, tickets["desk"])["tag"] == "gap"
        assert db.execute("SELECT count(*) FROM alerts").fetchone()[0] == 6
