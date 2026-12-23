from dataclasses import replace

from sguard import lessons as lab


def test_eligible() -> None:
    record = lab.Lesson("supply", "release", "HOLD_BUILD", "1" * 64,
                        "owner", "assessor", 10, 20)
    assert lab.eligible(record, 10)
    assert not lab.eligible(record, 20)
    for bad in (replace(record, review="owner"), replace(record, digest=""),
                replace(record, result="ALLOW"), replace(record, scope="other"),
                replace(record, check="arbitrary text"), replace(record, issued=11)):
        assert not lab.eligible(bad, 10)


def test_trial() -> None:
    lesson = lab.Lesson("agent", "scope", "DENY_TOOL", "2" * 64, "a", "b", 10, 20)
    ok = lab.Observation(lesson.digest, "DENY_TOOL", 0, True, "witness")
    assert lab.trial(lesson, ok, 18) == "CANDIDATE"
    for bad in (replace(ok, witness="a"), replace(ok, witness="b"),
                replace(ok, digest="3" * 64), replace(ok, outcome="PASS"),
                replace(ok, effects=1), replace(ok, effects=False), replace(ok, normal=False)):
        assert lab.trial(lesson, bad, 18) == "HOLD"
    assert lab.trial(lesson, ok, 20) == "HOLD"
