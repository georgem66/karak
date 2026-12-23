from sguard import ledger as log


def observe(db: log.DB, port: str, row: dict, event: str, now: int) -> int:
    if port == "eve" and row.get("event_type") == "alert":
        point = "uplink"
    elif (port == "host" and row.get("name") == "baseline_diff"
          and row.get("action") in {"added", "removed"}):
        point = "desk"
    else:
        raise ValueError("unsupported observation")
    return log.notice(db, point, "signal", event, now)


def gaps(required: dict, beats: dict, proofs: dict, now: int) -> dict[str, str]:
    if not required or set(required.values()) - {"block", "observe"}:
        raise ValueError("invalid inventory")
    result = {}
    for point in sorted(set(required) | set(beats) | set(proofs)):
        if point not in required:
            result[point] = "unknown"
        elif point not in beats:
            result[point] = "missing"
        elif not 0 <= now - beats[point] <= 30:
            result[point] = "stale"
        elif required[point] == "block" and (
            point not in proofs or not 0 <= now - proofs[point] <= 60
        ):
            result[point] = "unproven"
    return result


def raise_gaps(db: log.DB, missing: dict, ids: dict, now: int) -> dict[str, int]:
    if set(missing) != set(ids) or len(set(ids.values())) != len(ids):
        raise ValueError("outage IDs")
    return {p: log.notice(db, p if p in log.TARGETS else "unknown", "gap", ids[p], now)
            for p in missing}
