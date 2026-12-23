from contextlib import closing

from sguard import allowance as limit, ledger


def test_consume(tmp_path) -> None:
    path = tmp_path / "budget.sqlite"
    with closing(ledger.open_db(path)) as db:
        assert limit.consume(db, "payroll", "reviewer", "case3", 2, 3)
    with closing(ledger.open_db(path)) as db:
        assert limit.consume(db, "payroll", "reviewer", "case3", 1, 3)
        assert not limit.consume(db, "payroll", "reviewer", "case3", 1, 3)
        assert not limit.consume(db, "payroll", "reviewer", "case3", 1, 9)
        assert not limit.consume(db, "payroll", "reviewer", "case4", True, 3)
        assert limit.consume(db, "other", "reviewer", "case3", 1, 3)


def test_read_allowed() -> None:
    from sguard import team
    effects, alarms = [], []
    with closing(ledger.open_db()) as db:
        def ask(allowed: bool, count: int, event: str) -> bool:
            return limit.read_allowed(db, ("a", "person1", "case5"), allowed, count, 3,
                                      10, event, effects.append, alarms.append)
        assert not ask(False, 1, "1" * 32)
        assert ask(True, 2, "2" * 32)
        assert not ask(True, 2, "3" * 32)
        assert effects == [2] and db.wake.is_set()
        assert team.step(db, 10, {}, True, lambda: 200, alarms.append, {}) == {
            1: "OPERATOR", 2: "OPERATOR"}
        assert not alarms
