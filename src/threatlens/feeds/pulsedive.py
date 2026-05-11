"""Pulsedive community threat intelligence feed."""

from __future__ import annotations

import os

import httpx
from dotenv import load_dotenv

load_dotenv()

from threatlens.feeds.base import ThreatFeed
from threatlens.models import FeedResult


class PulsediveFeed(ThreatFeed):
    name = "pulsedive"
    description = "Pulsedive — community threat intelligence with IOC enrichment"

    def fetch(self, limit: int = 15, **kwargs) -> FeedResult:
        api_key = os.environ.get("PULSEDIVE_API_KEY", "")
        url = "https://pulsedive.com/api/explore.php"
        # Pulsedive explore API uses risk= queries; "type=threat" was removed.
        params: dict = {
            "q": "risk=high",
            "limit": str(limit),
            "pretty": "1",
        }
        if api_key:
            params["key"] = api_key

        try:
            resp = httpx.get(url, params=params, timeout=30.0, follow_redirects=True)
            resp.raise_for_status()
            data = resp.json()
        except Exception as e:
            return FeedResult(
                feed_name=self.name,
                raw_text=(
                    f"Pulsedive API error: {e}. "
                    "Register at https://pulsedive.com/ for a free API key "
                    "and set the PULSEDIVE_API_KEY environment variable."
                ),
            )

        results = data.get("results", []) or []
        parts = []
        for item in results[:limit]:
            indicator = item.get("indicator", "N/A")
            ioc_type  = item.get("type", "unknown")
            risk      = item.get("risk", "unknown")
            stamp     = item.get("stamp_seen", "N/A")
            updated   = item.get("stamp_updated", "N/A")
            summary_raw = item.get("summary", "")
            if isinstance(summary_raw, list):
                summary = "; ".join(str(s) for s in summary_raw[:3])
            elif isinstance(summary_raw, dict):
                summary = str(summary_raw)
            else:
                summary = str(summary_raw or "")
            summary = summary[:300]
            parts.append(
                f"[Pulsedive] {indicator}\n"
                f"  Type: {ioc_type} | Risk: {risk} | Last seen: {stamp} | Updated: {updated}\n"
                f"  {summary}".rstrip()
            )

        if not parts:
            return FeedResult(
                feed_name=self.name,
                raw_text=(
                    "No results from Pulsedive. "
                    "Set PULSEDIVE_API_KEY for enhanced access: https://pulsedive.com/"
                ),
            )

        return FeedResult(feed_name=self.name, raw_text="\n\n".join(parts))
