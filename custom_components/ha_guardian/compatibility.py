"""HA Guardian Core compatibility policy."""
import re

QUALIFIED_EXACT = frozenset({"2026.11.3"})
QUALIFIED_SERIES = frozenset({"2026.12"})


def supported_core(version):
    """Accept eligible stable Core releases only."""
    if not isinstance(version, str):
        return False

    if version in QUALIFIED_EXACT:
        return True

    match = re.fullmatch(
        r"([0-9]{4}\.[0-9]{1,2})\.[0-9]+",
        version,
    )

    return bool(
        match and match.group(1) in QUALIFIED_SERIES
    )
