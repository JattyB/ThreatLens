"""AlienVault OTX community threat pulses feed."""

from __future__ import annotations

import os

import httpx
from dotenv import load_dotenv

load_dotenv()

from threatlens.feeds.base import ThreatFeed
from threatlens.models import FeedResult


class AlienVaultOTXFeed(ThreatFeed):
    name = "otx"
    description = "AlienVault OTX — community threat pulses"

    def fetch(self, limit: int = 10, **kwargs) -> FeedResult:
        api_key = os.environ.get("OTX_API_KEY", "")
        url     = "https://otx.alienvault.com/api/v1/pulses/activity"
        params  = {"limit": limit, "page": 1}
        headers = {"Accept": "application/json"}
        if api_key:
            headers["X-OTX-API-KEY"] = api_key

        try:
            resp = httpx.get(url, params=params, headers=headers, timeout=30.0, follow_redirects=True)
            resp.raise_for_status()
            data = resp.json()
        except Exception as e:
            return FeedResult(
                feed_name=self.name,
                raw_text=(
                    f"OTX error: {e}. "
                    "Register at https://otx.alienvault.com/ for a free API key "
                    "and set the OTX_API_KEY environment variable."
                ),
            )

        pulses = (data.get("results", []) or [])[:limit]
        parts  = []
        for pulse in pulses:
            name      = pulse.get("name", "N/A")
            desc      = (pulse.get("description", "") or "")[:400]
            tags      = ", ".join(pulse.get("tags", [])[:8]) or "untagged"
            adversary = pulse.get("adversary", "") or "Unknown"
            ioc_count = len(pulse.get("indicators", []))
            created   = (pulse.get("created", "") or "")[:10]
            industries = ", ".join(pulse.get("industries", [])[:5]) or "general"
            parts.append(
                f"[OTX] {name}\n"
                f"  Adversary: {adversary} | Created: {created}\n"
                f"  Industries: {industries}\n"
                f"  Tags: {tags} | IOCs: {ioc_count}\n"
                f"  {desc}"
            )

        if not parts:
            return FeedResult(
                feed_name=self.name,
                raw_text=(
                    "No pulses found from AlienVault OTX. "
                    "Set OTX_API_KEY for authenticated access: https://otx.alienvault.com/"
                ),
            )

        return FeedResult(feed_name=self.name, raw_text="\n\n".join(parts))
