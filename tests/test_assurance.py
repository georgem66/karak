from dataclasses import replace

from sguard import assurance as a


def results() -> tuple[a.Finding, ...]:
    return tuple(a.Finding(src, "rev1", "pkg1", 10, "CLEAR") for src in sorted(a.REQUIRED))


def test_release() -> None:
    items = results()
    assert a.release("rev1", "pkg1", items, 10, 5) == "REVIEW"
    for changed in (items[1:], items + items[:1], (),
                    (replace(items[0], revision="old"), *items[1:]),
                    (replace(items[0], build="other"), *items[1:]),
                    (replace(items[0], state="CRITICAL"), *items[1:]),
                    (replace(items[0], state="UNKNOWN"), *items[1:])):
        assert a.release("rev1", "pkg1", changed, 10, 5) == "HOLD"
    assert a.release("rev1", "pkg1", items, 16, 5) == "HOLD"


def test_triage() -> None:
    assert a.triage("MATCH", True, True) == ("HOLD", "URGENT")
    assert a.triage("MATCH", False, True) == ("HOLD", "REMEDIATE")
    assert a.triage("NOT_AFFECTED", True, True) == ("REVIEW", "RECORD")
    for result in ("UNKNOWN", "", "other"):
        assert a.triage(result, False, True) == ("HOLD", "CHECK")
    assert a.triage("NOT_AFFECTED", False, False) == ("HOLD", "CHECK")
