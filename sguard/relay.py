from sguard import boundary
from sguard import ledger as log


def envelope(peer: str, dest: str, data: dict) -> str:
    if peer != "lab":
        raise ValueError("untrusted sender")
    return boundary.clean(dest, data)["id"]
