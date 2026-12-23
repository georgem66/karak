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
