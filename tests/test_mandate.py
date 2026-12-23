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
