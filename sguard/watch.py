def unusual(previous: str, action: str, profile: frozenset[tuple[str, str]]) -> bool:
    return (previous, action) not in profile
