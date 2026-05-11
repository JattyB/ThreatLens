"""abuse.ch feed connectors: URLhaus and ThreatFox."""

from __future__ import annotations

import gzip
import json

import httpx

from threatlens.feeds.base import ThreatFeed
from threatlens.models import FeedResult

URLHAUS_API     = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
THREATFOX_API   = "https://threatfox-api.abuse.ch/api/v1/"
THREATFOX_EXPORT = "https://threatfox.abuse.ch/export/json/recent/"


class URLhausFeed(ThreatFeed):
    """Fetches recent malicious URLs from abuse.ch URLhaus."""

    name = "urlhaus"
    description = "abuse.ch URLhaus — recent malicious URLs"

    def fetch(self, days: int = 7, limit: int = 15, keyword: str = "") -> FeedResult:
        try:
            response = httpx.post(
                URLHAUS_API,
                data={"limit": min(limit, 1000)},
                timeout=30,
            )
            response.raise_for_status()
            data = response.json()
        except httpx.TimeoutException:
            return FeedResult(
                feed_name=self.name,
                raw_text="URLhaus request timed out after 30s. Try again later.",
            )
        except httpx.HTTPStatusError as e:
            return FeedResult(
                feed_name=self.name,
                raw_text=f"URLhaus API returned HTTP {e.response.status_code}. The service may be temporarily unavailable.",
            )
        except httpx.ConnectError:
            return FeedResult(
                feed_name=self.name,
                raw_text="Cannot connect to URLhaus API. Check your internet connection.",
            )
        except Exception as e:
            return FeedResult(feed_name=self.name, raw_text=f"Error fetching URLhaus: {e}")

        if data.get("query_status") != "ok":
            return FeedResult(
                feed_name=self.name,
                raw_text=f"URLhaus returned status: {data.get('query_status')}",
            )

        urls = data.get("urls", [])[:limit]
        if not urls:
            return FeedResult(feed_name=self.name, raw_text="No recent malicious URLs found.")

        lines: list[str] = ["URLhaus Recent Malicious URLs\n"]
        for entry in urls:
            url       = entry.get("url", "")
            threat    = entry.get("threat", "")
            tags      = ", ".join(entry.get("tags") or [])
            host      = entry.get("host", "")
            date_added = entry.get("date_added", "")
            lines.append(
                f"URL: {url}\n"
                f"  Threat: {threat} | Host: {host} | Tags: {tags or 'none'} | Added: {date_added}"
            )

        return FeedResult(feed_name=self.name, raw_text="\n\n".join(lines))


class ThreatFoxFeed(ThreatFeed):
    """Fetches recent IOCs from abuse.ch ThreatFox.

    Tries the authenticated API first. If that returns 401 or an error status,
    falls back to the public gzip JSON export (no API key required).
    """

    name = "threatfox"
    description = "abuse.ch ThreatFox — community IOC feed"

    def _fetch_public_export(self, limit: int) -> FeedResult:
        """Download and parse the public ThreatFox JSON export."""
        try:
            response = httpx.get(THREATFOX_EXPORT, timeout=40, follow_redirects=True)
            response.raise_for_status()
        except httpx.TimeoutException:
            return FeedResult(
                feed_name=self.name,
                raw_text=(
                    "ThreatFox public export timed out. "
                    "Register a free API key at https://threatfox.abuse.ch/api/ for reliable access."
                ),
            )
        except httpx.HTTPStatusError as e:
            return FeedResult(
                feed_name=self.name,
                raw_text=(
                    f"ThreatFox export returned HTTP {e.response.status_code}. "
                    "Register a free API key at https://threatfox.abuse.ch/api/"
                ),
            )
        except httpx.ConnectError:
            return FeedResult(
                feed_name=self.name,
                raw_text="Cannot connect to ThreatFox. Check your internet connection.",
            )
        except Exception as e:
            return FeedResult(
                feed_name=self.name,
                raw_text=f"ThreatFox public export error: {e}",
            )

        content = response.content
        try:
            # Export may be gzip-compressed
            if content[:2] == b"\x1f\x8b":
                content = gzip.decompress(content)
            data = json.loads(content)
        except Exception as e:
            return FeedResult(
                feed_name=self.name,
                raw_text=f"Failed to parse ThreatFox export: {e}",
            )

        lines: list[str] = ["ThreatFox Recent IOCs (Public Export)\n"]
        count = 0

        # Format: {"id": [["first_seen", "ioc_type", "ioc_value", "malware", ...]], ...}
        if isinstance(data, dict):
            for entries in data.values():
                if count >= limit:
                    break
                if not entries or not isinstance(entries[0], list):
                    continue
                row = entries[0]
                first_seen = row[0] if len(row) > 0 else ""
                ioc_type   = row[1] if len(row) > 1 else ""
                ioc_value  = row[2] if len(row) > 2 else ""
                malware    = row[3] if len(row) > 3 else ""
                lines.append(
                    f"IOC: {ioc_value} ({ioc_type})\n"
                    f"  Malware: {malware} | First seen: {first_seen}"
                )
                count += 1
        elif isinstance(data, list):
            for entry in data[:limit]:
                ioc_value  = entry.get("ioc", entry.get("ioc_value", ""))
                ioc_type   = entry.get("ioc_type", "")
                malware    = entry.get("malware", entry.get("malware_alias", ""))
                first_seen = entry.get("first_seen", entry.get("first_seen_utc", ""))
                lines.append(
                    f"IOC: {ioc_value} ({ioc_type})\n"
                    f"  Malware: {malware} | First seen: {first_seen}"
                )

        if len(lines) <= 1:
            return FeedResult(
                feed_name=self.name,
                raw_text="ThreatFox export returned no parseable IOCs.",
            )

        return FeedResult(feed_name=self.name, raw_text="\n\n".join(lines))

    def fetch(self, days: int = 7, limit: int = 15, keyword: str = "") -> FeedResult:
        # Try the authenticated API first (works for some endpoints without a key)
        try:
            response = httpx.post(
                THREATFOX_API,
                json={"query": "get_iocs", "days": days},
                timeout=20,
            )
            if response.status_code == 401:
                return self._fetch_public_export(limit)
            response.raise_for_status()
            data = response.json()
        except httpx.TimeoutException:
            return self._fetch_public_export(limit)
        except httpx.HTTPStatusError:
            return self._fetch_public_export(limit)
        except httpx.ConnectError:
            return FeedResult(
                feed_name=self.name,
                raw_text="Cannot connect to ThreatFox. Check your internet connection.",
            )
        except Exception as e:
            return FeedResult(feed_name=self.name, raw_text=f"Error fetching ThreatFox: {e}")

        status = data.get("query_status", "")
        if status != "ok":
            # Any non-ok status (unauthorized, no_result, etc.) → try public export
            return self._fetch_public_export(limit)

        iocs = data.get("data", [])[:limit]
        if not iocs:
            return FeedResult(feed_name=self.name, raw_text="No recent IOCs found.")

        lines: list[str] = [f"ThreatFox IOC Feed — last {days} day(s)\n"]
        for entry in iocs:
            ioc_value  = entry.get("ioc", "")
            ioc_type   = entry.get("ioc_type", "")
            malware    = entry.get("malware", "")
            confidence = entry.get("confidence_level", "")
            tags       = ", ".join(entry.get("tags") or [])
            first_seen = entry.get("first_seen", "")
            lines.append(
                f"IOC: {ioc_value} ({ioc_type})\n"
                f"  Malware: {malware} | Confidence: {confidence}% | Tags: {tags or 'none'} | First seen: {first_seen}"
            )

        return FeedResult(feed_name=self.name, raw_text="\n\n".join(lines))
