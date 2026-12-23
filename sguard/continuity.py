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
