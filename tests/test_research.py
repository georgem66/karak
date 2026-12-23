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
