"""Spot passwords and API keys written into source files."""

import math
import re
from collections import Counter

_KNOWN = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{60,}|sk-(?:proj-|ant-)?[\w-]{24,}"
    r"|xox[abprs]-[A-Za-z0-9-]{20,}|AIza[\w-]{35}|sk_live_[A-Za-z0-9]{20,})|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)
_NAME = re.compile(r"(api_?key|secret|token|passw(or)?d|private_?key)$", re.I)
_PLACEHOLDER = re.compile(r"your|example|changeme|placeholder|dummy|test|xxx|<|\{|\.\.\.", re.I)


def entropy(text: str) -> float:
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def is_known_key(text: str) -> bool:
    match = _KNOWN.search(text)
    return bool(match) and not _PLACEHOLDER.search(match.group())


def is_named_secret(name: str, value: str) -> bool:
    """A random-looking value given to something called password, token, api_key and so on."""
    return bool(
        _NAME.search(name) and len(value) >= 12 and " " not in value and "/" not in value
        and not _PLACEHOLDER.search(value) and entropy(value) >= 3.2 and re.search(r"\d", value)
    )
