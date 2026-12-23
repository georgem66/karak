from contextlib import closing
from pathlib import Path

import pytest

from sguard import ledger as log


def test_journal(tmp_path: Path) -> None:
    path = tmp_path / "state.sqlite"
    with closing(log.open_db(path)) as db:
        assert not db.wake.is_set()
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM cases").fetchone()[0] == 0


def test_routes() -> None:
    with closing(log.open_db()) as db:
        assert log.routes("reports") == ("soc", "app-owner", "zone-web")
        assert log.routes("unknown") == ("soc", "duty", "zone-watch")
        assert db.execute("SELECT count(*) FROM alerts").fetchone()[0] == 0


def test_record() -> None:
    with closing(log.open_db()) as db, db:
        db.execute("INSERT INTO cases VALUES(1,'desk','signal','a','NOTICE',10,NULL,NULL)")
        seq = log.record(db, 1, 10, "sensor", "NOTICE", True)
        assert [r[0] for r in db.execute(
            "SELECT dest FROM alerts WHERE seq=? ORDER BY dest", (seq,)
        )] == ["it-owner", "soc", "zone-office"]


def test_notice(tmp_path: Path) -> None:
    path = tmp_path / "state.sqlite"
    with closing(log.open_db(path)) as db:
        one = log.notice(db, "desk", "signal", "a" * 32, 7)
        assert db.wake.is_set() and not db.in_transaction
        with pytest.raises(ValueError, match="transaction required"):
            log.enqueue(db, "desk", "signal", "d" * 32, 8)
    with closing(log.open_db(path)) as db:
        assert log.notice(db, "desk", "signal", "a" * 32, 8) == one
        assert not db.wake.is_set()
        with pytest.raises(ValueError):
            log.notice(db, "uplink", "signal", "a" * 32, 9)
        two = log.notice(db, "desk", "signal", "b" * 32, 10)
        assert log.case(db, one)["phase"] == "NOTICE"
        assert log.case(db, two)["phase"] == "NOTICE"
        assert db.execute("SELECT count(*) FROM alerts").fetchone()[0] == 6
        with pytest.raises(ValueError):
            log.notice(db, "desk", "signal", "free text", 11)


def test_feed() -> None:
    with closing(log.open_db()) as db:
        key = log.notice(db, "uplink", "signal", "f" * 32, 10)
        with db:
            log.record(db, key, 11, "triage", "LINKED")
        assert log.feed(db, key, 1) == [(2, 11, "triage", "LINKED")]
        assert log.feed(db, key, 2) == []
