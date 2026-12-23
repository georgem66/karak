from dataclasses import dataclass


@dataclass(frozen=True)
class Takeover:
    service: str
    revision: str
    observed: int
    clean: bool
    serving: bool
    fenced: bool


def isolation(service: str, revision: str, proof: Takeover | None, now: int,
              ttl: int, approved: bool) -> str:
    valid = (type(proof) is Takeover and bool(service) and bool(revision)
             and (proof.service, proof.revision) == (service, revision)
             and all(type(v) is int for v in (now, proof.observed, ttl))
             and ttl > 0 and 0 <= proof.observed <= now <= proof.observed + ttl
             and all(v is True for v in (proof.clean, proof.serving, proof.fenced)))
    return "SERVER_ELIGIBLE" if valid or approved is True else "WORKLOAD_ONLY"


@dataclass(frozen=True)
class Trial:
    interrupted: int
    recovered: int
    ready: int
    max_outage: int
    max_loss: int
    integrity: bool
    clean: bool
    permitted: bool
    business: bool


def restored(trial: Trial) -> str:
    times = (trial.interrupted, trial.recovered, trial.ready, trial.max_outage, trial.max_loss)
    if not all(type(x) is int and x >= 0 for x in times):
        return "HOLD"
    if (not 0 <= trial.ready - trial.interrupted <= trial.max_outage
            or not 0 <= trial.interrupted - trial.recovered <= trial.max_loss):
        return "HOLD"
    checks = (trial.integrity, trial.clean, trial.permitted, trial.business)
    return "REVIEW" if all(v is True for v in checks) else "HOLD"
