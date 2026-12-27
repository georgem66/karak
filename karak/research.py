import hashlib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass

import httpx

SOURCES = frozenset({"OISF/suricata", "osquery/osquery", "aquasecurity/trivy",
                     "modelcontextprotocol/python-sdk", "SigmaHQ/sigma",
                     "open-policy-agent/opa", "prometheus/alertmanager"})

APPROVED_LICENSES = frozenset({
    "Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MPL-2.0",
    "GPL-2.0-only", "GPL-2.0-or-later", "LGPL-2.1-only", "LGPL-2.1-or-later",
    "DRL-1.1",
})


@dataclass(frozen=True)
class Card:
    repo: str
    commit: str
    digest: str
    license_id: str


def card(repo: str, commit: str, body: bytes, license_id: str) -> Card:
    if repo not in SOURCES or not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("unapproved source")
    if not 0 < len(body) <= 262144 or not re.fullmatch("[A-Za-z0-9.+-]{1,64}", license_id):
        raise ValueError("invalid reference")
    if license_id not in APPROVED_LICENSES:
        raise ValueError("rights review")
    body.decode("utf-8", errors="strict")
    return Card(repo, commit, hashlib.sha256(body).hexdigest(), license_id)


def manual(repo: str, commit: str, license_id: str,
           transport: httpx.BaseTransport) -> Card:
    if repo not in SOURCES or not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("unapproved source")
    url = f"https://api.github.com/repos/{repo}/readme"
    headers = {"Accept": "application/vnd.github.raw+json", "Accept-Encoding": "identity"}
    with httpx.Client(transport=transport, trust_env=False, timeout=5.0,
                      follow_redirects=False) as client:
        with client.stream("GET", url, params={"ref": commit}, headers=headers) as reply:
            reply.raise_for_status()
            if reply.headers.get("content-encoding", "identity") != "identity":
                raise ValueError("encoding")
            body = bytearray()
            for chunk in reply.iter_bytes(8192):
                if len(body) + len(chunk) > 262144:
                    raise ValueError("oversize")
                body.extend(chunk)
    return card(repo, commit, bytes(body), license_id)


REQUESTS = {
    "leader": ("DELIVERY", "ASSIGNMENTS"),
    "triage": ("OWNER", "SCOPE"), "control": ("DENY_PROOF", "ROUTE"),
    "repair": ("BASELINE", "APPROVAL"), "integrity": ("VERSION", "LOCATION"),
    "prevention": ("NEGATIVE", "POSITIVE"), "stability": ("LATENCY", "ERRORS"),
    "watch": ("REPEAT", "COVERAGE"),
}
Example = tuple[str, Card, str, str, str]


def fit(rows: list[Example], approved: frozenset[Card]) -> dict[tuple, str]:
    counts = defaultdict(Counter)
    seen = set()
    for case_id, source, role, tag, label in rows:
        if (not case_id or (case_id, role) in seen or source not in approved
                or tag not in {"signal", "denial", "gap", "export"}
                or label not in REQUESTS.get(role, ())):
            raise ValueError("unreviewed lesson")
        seen.add((case_id, role))
        counts[role, tag][label] += 1
    model = {}
    for key, bucket in counts.items():
        best = bucket.most_common(2)
        if len(best) == 1 or best[0][1] > best[1][1]:
            model[key] = best[0][0]
    return model


def score(train: list[Example], hold: list[Example],
          approved: frozenset[Card]) -> tuple[int, int, int]:
    if not train or not hold or {r[0] for r in train} & {r[0] for r in hold}:
        raise ValueError("invalid split")
    model = fit(train, approved)
    fit(hold, approved)
    pairs = [(model.get((role, tag)), label) for _, _, role, tag, label in hold]
    return sum(a == b for a, b in pairs), sum(a is None for a, _ in pairs), len(pairs)
