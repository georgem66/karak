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
