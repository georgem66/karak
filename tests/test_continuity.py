from dataclasses import replace

from sguard import continuity as c


def test_isolation() -> None:
    good = c.Takeover("payroll", "R3", 50, True, True, True)
    assert c.isolation("payroll", "R3", None, 50, 10, False) == "WORKLOAD_ONLY"
    assert c.isolation("payroll", "R3", good, 60, 10, False) == "SERVER_ELIGIBLE"
    assert c.isolation("payroll", "R3", good, 61, 10, False) == "WORKLOAD_ONLY"
    assert c.isolation("payroll", "R3", None, 50, 10, True) == "SERVER_ELIGIBLE"
    for proof in (replace(good, clean=False), replace(good, serving=False),
                  replace(good, fenced=False), replace(good, revision="old"),
                  replace(good, service="other"), replace(good, observed=51)):
        assert c.isolation("payroll", "R3", proof, 50, 10, False) == "WORKLOAD_ONLY"


def test_restored() -> None:
    trial = c.Trial(100, 95, 130, 30, 5, True, True, True, True)
    assert c.restored(trial) == "REVIEW"
    for bad in (replace(trial, ready=131), replace(trial, recovered=94),
                replace(trial, recovered=101), replace(trial, ready=99),
                replace(trial, integrity=False), replace(trial, clean=False),
                replace(trial, permitted=False), replace(trial, business=False),
                replace(trial, max_loss=True)):
        assert c.restored(bad) == "HOLD"
