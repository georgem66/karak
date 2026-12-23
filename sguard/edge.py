from dataclasses import dataclass


@dataclass(frozen=True)
class Call:
    actor: str | None
    method: str
    path: str
    query: str = ""
    size: int = 0


def permit(req: Call) -> bool:
    return (type(req.size) is int and req == Call("reader", "GET", "/summary"))
