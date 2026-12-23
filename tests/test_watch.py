from contextlib import closing

from sguard import ledger, watch


def test_unusual() -> None:
    known = frozenset({("START", "read"), ("read", "read"), ("START", "print")})
    assert not watch.unusual("START", "print", known)
    assert not watch.unusual("read", "read", known)
    assert watch.unusual("read", "print", known)
    assert watch.unusual("START", "new_operation", known)
    assert watch.unusual("START", "read", frozenset())


def test_intercept(tmp_path) -> None:
    path = tmp_path / "watch.sqlite"
    key = ("site1", "user7")
    profile = frozenset({("START", "read"), ("read", "read"), ("START", "print")})
    effects, alarms = [], []
    with closing(ledger.open_db(path)) as db:
        assert watch.intercept(db, key, "read", True, profile, "1" * 32, 1,
                               effects.append, alarms.append) == "ALLOW"
        assert not db.wake.is_set()
        assert watch.intercept(db, key, "print", True, profile, "2" * 32, 2,
                               effects.append, alarms.append) == "HOLD"
        assert db.wake.is_set() and ledger.case(db, 1)["tag"] == "signal"
        db.wake.clear()
        assert watch.intercept(db, key, "print", True, profile, "2" * 32, 2,
                               effects.append, alarms.append) == "HOLD"
        assert not db.wake.is_set()
        assert db.execute("SELECT count(*) FROM alerts").fetchone()[0] == 3
    with closing(ledger.open_db(path)) as db:
        assert watch.intercept(db, key, "read", True, profile, "3" * 32, 3,
                               effects.append, alarms.append) == "HOLD"
        assert watch.intercept(db, ("site1", "user8"), "print", True, profile,
                               "4" * 32, 4, effects.append, alarms.append) == "ALLOW"
        assert effects == ["read", "print"] and not alarms


def test_challenge() -> None:
    roles = []
    def worker(frame: dict) -> str:
        roles.append(frame["role"])
        return frame["choices"][0]
    with closing(ledger.open_db()) as db:
        result = watch.challenge(db, worker)
        assert result == (["read"], ["ALLOW", "HOLD", "HOLD"], 0)
        assert roles[0] == "leader"
        assert ledger.case(db, 1)["phase"] == "OPERATOR"
        assert ledger.case(db, 2)["phase"] == "OPERATOR"


def test_response_gate() -> None:
    from dataclasses import replace
    sample = watch.Trace(0, 10, 100, 1000, 5000, 0, 0, True)
    assert watch.response_gate(sample) == "REVIEW"
    for bad in (replace(sample, decision=11), replace(sample, dispatch=101),
                replace(sample, contained=1001), replace(sample, alerted=5001),
                replace(sample, dispatch=-1), replace(sample, contained=None),
                replace(sample, leaked=1), replace(sample, retries=1),
                replace(sample, retries=False), replace(sample, normal=False)):
        assert watch.response_gate(bad) == "HOLD"
    assert watch.response_gate(replace(sample, contained=12, dispatch=95)) == "REVIEW"
