import hashlib
import re
from dataclasses import dataclass

SOURCES = frozenset({"OISF/suricata", "osquery/osquery", "aquasecurity/trivy",
                     "modelcontextprotocol/python-sdk", "SigmaHQ/sigma",
                     "open-policy-agent/opa", "prometheus/alertmanager"})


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
    if license_id in {"NONE", "NOASSERTION"}:
        raise ValueError("rights review")
    body.decode("utf-8", errors="strict")
    return Card(repo, commit, hashlib.sha256(body).hexdigest(), license_id)


import httpx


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
