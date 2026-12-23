import asyncio
from contextlib import closing
from dataclasses import replace

import pytest

from sguard import incident, leader, ledger, mandate, team


def test_restore_preserves_the_hold_and_unfinished_assignment(tmp_path):
    source = tmp_path / "source.sqlite"
    image = tmp_path / "snapshot.sqlite"
    target = tmp_path / "restore.sqlite"
    op = mandate.Operation("a", "root", "agent", "read", "summary", "desk", "review", 10)
    grant = mandate.Permit(op, 100)
    effects = []
    with closing(ledger.open_db(source)) as db:
        bad = replace(op, destination="outside")
        assert incident.request(db, bad, grant, 10, "a" * 32, effects.append, pytest.fail) == "HOLD"
        assert leader.declare(db, leader.claim(db, "primary", 10), 1, 10)
        assert team.reserve(db, 1, "leader", 10)
        journal = ledger.feed(db, 1)
        assert journal[-1][3] == "ASSIGNED"
        with closing(ledger.open_db(image)) as snapshot:
            db.backup(snapshot)
        ledger.notice(db, "desk", "gap", "b" * 32, 11)

    with closing(ledger.open_db(image)) as snapshot, closing(ledger.open_db(target)) as restored:
        snapshot.backup(restored)

    async def restart(db):
        ready, stop, settled = asyncio.Event(), asyncio.Event(), asyncio.Event()
        calls = []
        task = asyncio.create_task(team.listen(
            db, ready, stop, lambda: 41, lambda: True, lambda: 200,
            pytest.fail, calls.append, settled=settled))
        try:
            await asyncio.wait_for(settled.wait(), 1)
            assert ready.is_set() and not calls
            assert ledger.case(db, 1)["phase"] == "OPERATOR"
            assert ledger.feed(db, 1)[-1][3] == "VETO"
        finally:
            stop.set()
            await asyncio.wait_for(task, 1)

    with closing(ledger.open_db(target)) as db:
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        assert ledger.feed(db, 1) == journal
        assert db.execute("SELECT count(*) FROM cases").fetchone()[0] == 1
        asyncio.run(restart(db))
        assert incident.request(db, op, grant, 42, "c" * 32, effects.append, pytest.fail) == "HOLD"
        assert not effects
        other = replace(op, job="unrelated")
        result = incident.request(db, other, mandate.Permit(other, 100), 43,
                                  "d" * 32, effects.append, pytest.fail)
        assert result == "ALLOW" and effects == ["summary"]
