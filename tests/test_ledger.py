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
