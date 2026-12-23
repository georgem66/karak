import pytest

from sguard import research as lab


def test_card() -> None:
    raw = b"Lab manual"
    card = lab.card("OISF/suricata", "a" * 40, raw, "GPL-2.0-only")
    assert len(card.digest) == 64 and card.repo == "OISF/suricata"
    for repo, ref, body in (("other/source", "a" * 40, raw),
                            (card.repo, "main", raw), (card.repo, card.commit, b"")):
        with pytest.raises(ValueError):
            lab.card(repo, ref, body, "GPL-2.0-only")


def test_manual() -> None:
    import httpx
    requests = []
    def reply(req: httpx.Request) -> httpx.Response:
        requests.append((req.method, str(req.url)))
        return httpx.Response(200, content=b"Training reference")
    ref = "1" * 40
    with httpx.MockTransport(reply) as transport:
        result = lab.manual("osquery/osquery", ref, "Apache-2.0", transport)
        assert result.commit == ref
        with pytest.raises(ValueError):
            lab.manual("osquery/osquery", "main", "Apache-2.0", transport)
    assert requests == [("GET", f"https://api.github.com/repos/osquery/osquery/readme?ref={ref}")]
