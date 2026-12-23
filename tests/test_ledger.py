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
