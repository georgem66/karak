from math import ceil
from sguard.watch import Trace, response_gate


def measure(profiles: dict, seen: set[str], evidence: set[str]) -> dict:
    if type(profiles) is not dict or set(profiles) != {"normal", "peak", "degraded"}:
        raise ValueError("profiles")
    fields = set(Trace.__annotations__)
    output = {}
    for label, rows in profiles.items():
        if type(rows) is not list or len(rows) != 1000:
            raise ValueError("trial count")
        spans = {k: [] for k in ("decision", "dispatch", "contained", "alerted")}
        for row in rows:
            if type(row) is not dict or set(row) != fields | {"id", "evidence"}:
                raise ValueError("invalid trial")
            for key, bag in (("id", seen), ("evidence", evidence)):
                value = row[key]
                if type(value) is not str or not value.strip() or value in bag:
                    raise ValueError("invalid or reused receipt")
                bag.add(value)
            sample = Trace(**{k: row[k] for k in fields})
            if response_gate(sample) != "REVIEW":
                raise ValueError("unsafe or late")
            for name in spans:
                spans[name].append(row[name] - sample.start)
        for name, times in spans.items():
            times.sort()
            output[label, name] = tuple(times[ceil(len(times)*q)-1] for q in (.5,.95,.99,1.0))
    return output


def reconcile(required: set[str], binding: dict, packets: dict) -> dict:
    if type(required) is not set or not required or type(packets) is not dict:
        raise ValueError("empty or malformed scope")
    if set(binding) != {"scope", "candidate", "policy"} or set(packets) != required:
        raise ValueError("unmatched scope")
    if not all(type(v) is str and v.strip() for v in (*required, *binding.values())):
        raise ValueError("invalid identifiers")
    seen, evidence, results = set(), set(), {}
    for route in sorted(required):
        record = packets[route]
        if type(record) is not dict or set(record) != set(binding) | {"route", "profiles"}:
            raise ValueError("bad packet")
        if record["route"] != route or any(record[k] != v for k, v in binding.items()):
            raise ValueError("mismatched binding")
        results[route] = measure(record["profiles"], seen, evidence)
    return results
