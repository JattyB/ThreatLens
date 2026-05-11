"""Regex-based IOC (Indicator of Compromise) extractor.

This module extracts structured IOCs from unstructured threat intelligence text
using carefully tuned regular expressions. Each regex targets a specific IOC type
with patterns designed to minimize false positives.

Design decision: We use regex for deterministic IOC extraction rather than relying
solely on an LLM. This gives us:
  1. Reproducible results (same input → same IOCs every time)
  2. Speed — regex runs in microseconds vs seconds for LLM calls
  3. No API cost for extraction
  4. The LLM is then used for *contextual* analysis on top of these extractions

The LLM enriches what regex finds (adds context, confidence, relevance) rather
than replacing it.
"""

from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv6Address

from threatlens.models import IOC, IOCType


# ---------------------------------------------------------------------------
# Compiled regex patterns
# ---------------------------------------------------------------------------

# Defanged IOC handling: analysts often write 192.168.1[.]1 or hxxps://
_DEFANG_DOT = re.compile(r"\[\.?\]")
_DEFANG_HTTP = re.compile(r"hxxps?", re.IGNORECASE)

PATTERNS: dict[IOCType, re.Pattern[str]] = {
    # IPv4 — standard dotted-quad, excluding obvious non-IPs
    IOCType.IPV4: re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1?\d{1,2})\b"
    ),
    # IPv6 — simplified pattern covering most common representations
    IOCType.IPV6: re.compile(
        r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
        r"|\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b"
        r"|\b::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}\b"
    ),
    # Domain — at least one dot, valid TLD, not an IP
    IOCType.DOMAIN: re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
        r"(?:com|net|org|io|info|biz|xyz|top|ru|cn|uk|de|fr|jp|au|ca|"
        r"gov|edu|mil|int|onion|bit)\b",
        re.IGNORECASE,
    ),
    # URL — http(s) with path
    IOCType.URL: re.compile(
        r"https?://[^\s<>\"')\]]+",
        re.IGNORECASE,
    ),
    # Email
    IOCType.EMAIL: re.compile(
        r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"
    ),
    # MD5 — exactly 32 hex chars
    IOCType.MD5: re.compile(r"\b[0-9a-fA-F]{32}\b"),
    # SHA-1 — exactly 40 hex chars
    IOCType.SHA1: re.compile(r"\b[0-9a-fA-F]{40}\b"),
    # SHA-256 — exactly 64 hex chars
    IOCType.SHA256: re.compile(r"\b[0-9a-fA-F]{64}\b"),
    # CVE IDs
    IOCType.CVE: re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE),
    # Windows file paths
    IOCType.FILE_PATH: re.compile(
        r"(?:[A-Z]:\\|\\\\)[^\s<>\"'|;:]+",
        re.IGNORECASE,
    ),
    # Windows registry keys
    IOCType.REGISTRY_KEY: re.compile(
        r"\b(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[^\s<>\"']+",
        re.IGNORECASE,
    ),
}

# Known false-positive IPs to skip (common in examples/docs)
_FP_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255", "1.2.3.4", "8.8.8.8"}


def refang(text: str) -> str:
    """Convert defanged IOCs back to their original form for extraction.

    Analysts commonly defang indicators in reports to prevent accidental clicks:
      - 192.168.1[.]1  →  192.168.1.1
      - hxxps://evil.com  →  https://evil.com
    """
    text = _DEFANG_DOT.sub(".", text)
    text = _DEFANG_HTTP.sub(lambda m: m.group().replace("xx", "tt"), text)
    return text


def _is_valid_ipv4(value: str) -> bool:
    """Validate IPv4 and reject common false positives."""
    if value in _FP_IPS:
        return False
    try:
        IPv4Address(value)
        return True
    except ValueError:
        return False


def _is_valid_ipv6(value: str) -> bool:
    """Validate IPv6 address."""
    try:
        IPv6Address(value)
        return True
    except ValueError:
        return False


def _get_context(text: str, match_start: int, match_end: int, window: int = 80) -> str:
    """Extract surrounding context for an IOC match.

    This context window is later passed to the LLM to help it assess
    relevance and confidence of each IOC.
    """
    start = max(0, match_start - window)
    end = min(len(text), match_end + window)
    snippet = text[start:end].replace("\n", " ").strip()
    return f"...{snippet}..."


def extract_iocs(text: str) -> list[IOC]:
    """Extract all IOCs from raw text.

    Args:
        text: Raw threat intelligence text (report, feed entry, article, etc.)

    Returns:
        Deduplicated list of IOC objects with type, value, and surrounding context.

    Processing order matters — we extract longer hashes first (SHA-256 before SHA-1
    before MD5) because a SHA-256 would partially match the MD5 and SHA-1 patterns.
    We track seen values to deduplicate across types.
    """
    # Refang the text so defanged IOCs are caught
    cleaned = refang(text)

    found: list[IOC] = []
    seen: set[str] = set()

    # Process in order: longer hashes first, then everything else
    ordered_types = [
        IOCType.SHA256, IOCType.SHA1, IOCType.MD5,  # longest hash first
        IOCType.CVE, IOCType.URL, IOCType.EMAIL,
        IOCType.IPV4, IOCType.IPV6, IOCType.DOMAIN,
        IOCType.FILE_PATH, IOCType.REGISTRY_KEY,
    ]

    for ioc_type in ordered_types:
        pattern = PATTERNS.get(ioc_type)
        if pattern is None:
            continue

        for match in pattern.finditer(cleaned):
            value = match.group().strip().rstrip(".,;:")

            # Skip if already extracted (dedup)
            if value.lower() in seen:
                continue

            # Type-specific validation
            if ioc_type == IOCType.IPV4 and not _is_valid_ipv4(value):
                continue
            if ioc_type == IOCType.IPV6 and not _is_valid_ipv6(value):
                continue
            # Don't extract a domain if it's already part of a URL
            if ioc_type == IOCType.DOMAIN and any(
                value.lower() in s for s in seen if s.startswith("http")
            ):
                continue

            seen.add(value.lower())
            context = _get_context(cleaned, match.start(), match.end())

            found.append(IOC(
                value=value,
                ioc_type=ioc_type,
                context=context,
                confidence=0.9,  # regex matches are high-confidence
            ))

    return found
