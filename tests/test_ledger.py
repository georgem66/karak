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
