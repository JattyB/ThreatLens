"""Regex-based IOC (Indicator of Compromise) extractor."""

from __future__ import annotations

import re
from ipaddress import IPv4Address, IPv6Address

from threatlens.models import IOC, IOCType


_DEFANG_DOT = re.compile(r"\[\.?\]")
_DEFANG_HTTP = re.compile(r"hxxps?", re.IGNORECASE)

PATTERNS: dict[IOCType, re.Pattern[str]] = {
    IOCType.IPV4: re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1?\d{1,2})\b"
    ),
    IOCType.IPV6: re.compile(
        r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
        r"|\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b"
        r"|\b::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}\b"
    ),
    IOCType.DOMAIN: re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
        r"(?:com|net|org|io|info|biz|xyz|top|ru|cn|uk|de|fr|jp|au|ca|"
        r"gov|edu|mil|int|onion|bit)\b",
        re.IGNORECASE,
    ),
    IOCType.URL: re.compile(
        r"https?://[^\s<>\"')\]]+",
        re.IGNORECASE,
    ),
    IOCType.EMAIL: re.compile(
        r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"
    ),
    IOCType.MD5: re.compile(r"\b[0-9a-fA-F]{32}\b"),
    IOCType.SHA1: re.compile(r"\b[0-9a-fA-F]{40}\b"),
    IOCType.SHA256: re.compile(r"\b[0-9a-fA-F]{64}\b"),
    IOCType.CVE: re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE),
    IOCType.FILE_PATH: re.compile(
        r"(?:[A-Z]:\\|\\\\)[^\s<>\"'|;:]+",
        re.IGNORECASE,
    ),
    IOCType.REGISTRY_KEY: re.compile(
        r"\b(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[^\s<>\"']+",
        re.IGNORECASE,
    ),
}

_FP_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255", "1.2.3.4", "8.8.8.8"}


def refang(text: str) -> str:
    """Convert defanged IOCs back to their original form."""
    text = _DEFANG_DOT.sub(".", text)
    text = _DEFANG_HTTP.sub(lambda m: re.sub(r"xx", "tt", m.group(), flags=re.IGNORECASE), text)
    return text


def _is_valid_ipv4(value: str) -> bool:
    if value in _FP_IPS:
        return False
    try:
        IPv4Address(value)
        return True
    except ValueError:
        return False


def _is_valid_ipv6(value: str) -> bool:
    try:
        IPv6Address(value)
        return True
    except ValueError:
        return False


def _get_context(text: str, match_start: int, match_end: int, window: int = 80) -> str:
    start = max(0, match_start - window)
    end = min(len(text), match_end + window)
    snippet = text[start:end].replace("\n", " ").strip()
    return f"...{snippet}..."


def extract_iocs(text: str) -> list[IOC]:
    """Extract all IOCs from raw text."""
    cleaned = refang(text)

    found: list[IOC] = []
    seen: set[str] = set()

    ordered_types = [
        IOCType.SHA256, IOCType.SHA1, IOCType.MD5,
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

            if value.lower() in seen:
                continue

            if ioc_type == IOCType.IPV4 and not _is_valid_ipv4(value):
                continue
            if ioc_type == IOCType.IPV6 and not _is_valid_ipv6(value):
                continue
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
                confidence=0.9,
            ))

    return found
