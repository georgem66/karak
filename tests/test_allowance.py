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
