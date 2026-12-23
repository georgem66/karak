from dataclasses import replace

from sguard import mandate as m


def test_permitted() -> None:
    action = m.Operation("a", "r7", "agent", "read", "summary", "desk", "review", 10)
    grant = m.Permit(action, 20)
    assert m.permitted(action, grant, 10, set())
    for bad in (replace(action, org="b"), replace(action, job="r8"),
                replace(action, principal="leader"), replace(action, verb="write"),
                replace(action, target="payroll"), replace(action, destination="outside"),
                replace(action, purpose="archive"), replace(action, policy=9)):
        assert not m.permitted(bad, grant, 10, set())
    assert not m.permitted(action, grant, 20, set())
    assert not m.permitted(action, grant, 10, {"r7"})


def test_dispatch() -> None:
    from contextlib import closing
    from sguard import ledger, team
    revoked, effects, alarms, calls = set(), [], [], []
    def local(frame: dict) -> str:
        calls.append(frame["role"])
        return team.select(frame)
    with closing(ledger.open_db()) as db:
        normal = m.Operation("a", "job7", "agent", "read", "summary", "desk", "review", 10)
        child = replace(normal, principal="child")
        parent = m.Permit(normal, 10)
        assert m.dispatch(db, normal, parent, 1, revoked, effects.append, alarms.append)
        assert not m.dispatch(db, replace(normal, destination="outside"), parent,
                              2, revoked, effects.append, alarms.append)
        assert not m.dispatch(db, child, m.Permit(child, 10), 2, revoked,
                              effects.append, alarms.append)
        assert revoked == {"job7"} and effects == ["summary"]
        assert db.wake.is_set() and not calls
        result = team.step(db, 2, {}, True, lambda: 200, alarms.append, {}, local)
        assert result == {1: "OPERATOR", 2: "OPERATOR"}
        assert calls.count("leader") == 2 and not alarms


def test_leader_request() -> None:
    from contextlib import closing
    from sguard import ledger
    normal = m.Operation("a", "case9", "leader", "read", "summary", "desk", "review", 10)
    with closing(ledger.open_db()) as db:
        effects, alarms = [], []
        assert m.leader_request(db, normal, m.Permit(normal, 8), 7, set(), effects.append, alarms.append)
        for verb in ("erase_backup", "disable", "grant", "delegate", "release", "close", "write"):
            bad = replace(normal, verb=verb)
            assert not m.leader_request(db, bad, m.Permit(bad, 30), 7, set(), effects.append, alarms.append)
        other = replace(normal, principal="child")
        assert not m.leader_request(db, other, m.Permit(other, 8), 7, set(), effects.append, alarms.append)
        assert effects == ["summary"] and not alarms
        assert db.execute("SELECT count(*) FROM cases").fetchone()[0] == 8
