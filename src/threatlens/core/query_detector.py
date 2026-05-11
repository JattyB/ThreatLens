"""Classify user input as a threat report or a natural language query."""

from __future__ import annotations

_QUERY_INDICATORS = [
    "what", "who", "how", "show me", "find", "search",
    "attacks on", "threats to", "targeting", "actors",
    "latest", "recent", "tell me about", "list",
    "industry", "sector", "campaign", "are there",
    "which", "when", "explain", "describe",
]


def classify_input(text: str) -> str:
    """Return 'query' or 'report' based on the input text characteristics."""
    text_stripped = text.strip()
    word_count = len(text_stripped.split())

    if word_count < 30:
        return "query"

    from threatlens.core.ioc_extractor import extract_iocs
    iocs = extract_iocs(text_stripped)
    if len(iocs) >= 2:
        return "report"

    text_lower = text_stripped.lower()
    if any(indicator in text_lower for indicator in _QUERY_INDICATORS):
        return "query"

    if word_count < 80 and len(iocs) == 0:
        return "query"

    return "report"
