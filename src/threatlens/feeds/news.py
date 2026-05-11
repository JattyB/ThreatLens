"""Cybersecurity news RSS feeds."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

import httpx

from threatlens.feeds.base import ThreatFeed
from threatlens.models import FeedResult


def _strip_html(text: str) -> str:
    return re.sub(r"<[^>]+>", "", text or "").strip()


class TheHackerNewsFeed(ThreatFeed):
    name = "hackernews"
    description = "The Hacker News — cybersecurity news"

    def fetch(self, limit: int = 10, **kwargs) -> FeedResult:
        try:
            resp = httpx.get(
                "https://feeds.feedburner.com/TheHackersNews",
                timeout=30.0,
                follow_redirects=True,
            )
            resp.raise_for_status()
        except httpx.TimeoutException:
            return FeedResult(feed_name=self.name, raw_text="Error fetching TheHackerNews: request timed out")
        except Exception as e:
            return FeedResult(feed_name=self.name, raw_text=f"Error fetching TheHackerNews: {e}")

        try:
            root = ET.fromstring(resp.text)
        except ET.ParseError as e:
            return FeedResult(feed_name=self.name, raw_text=f"Error fetching TheHackerNews: RSS parse failed — {e}")

        channel = root.find("channel")
        if channel is None:
            return FeedResult(feed_name=self.name, raw_text="Error fetching TheHackerNews: no channel element in RSS")

        parts = []
        for item in channel.findall("item")[:limit]:
            title = item.findtext("title", "")
            desc  = _strip_html(item.findtext("description", ""))[:500]
            pub   = item.findtext("pubDate", "")
            link  = item.findtext("link", "")
            parts.append(
                f"[TheHackerNews] {title}\n"
                f"  Published: {pub}\n"
                f"  {desc}\n"
                f"  Link: {link}"
            )

        if not parts:
            return FeedResult(feed_name=self.name, raw_text="No articles found in TheHackerNews RSS feed")

        return FeedResult(feed_name=self.name, raw_text="\n\n".join(parts))


class BleepingComputerFeed(ThreatFeed):
    name = "bleepingcomputer"
    description = "BleepingComputer — ransomware & breach news"

    def fetch(self, limit: int = 10, **kwargs) -> FeedResult:
        try:
            resp = httpx.get(
                "https://www.bleepingcomputer.com/feed/",
                timeout=30.0,
                follow_redirects=True,
                headers={"User-Agent": "ThreatLens/2.0"},
            )
            resp.raise_for_status()
        except httpx.TimeoutException:
            return FeedResult(feed_name=self.name, raw_text="Error fetching BleepingComputer: request timed out")
        except Exception as e:
            return FeedResult(feed_name=self.name, raw_text=f"Error fetching BleepingComputer: {e}")

        try:
            root = ET.fromstring(resp.text)
        except ET.ParseError as e:
            return FeedResult(feed_name=self.name, raw_text=f"Error fetching BleepingComputer: RSS parse failed — {e}")

        channel = root.find("channel")
        if channel is None:
            return FeedResult(feed_name=self.name, raw_text="Error fetching BleepingComputer: no channel element in RSS")

        parts = []
        for item in channel.findall("item")[:limit]:
            title = item.findtext("title", "")
            desc  = _strip_html(item.findtext("description", ""))[:500]
            pub   = item.findtext("pubDate", "")
            tags  = ", ".join(c.text for c in item.findall("category") if c.text)[:100]
            parts.append(
                f"[BleepingComputer] {title}\n"
                f"  Published: {pub}\n"
                f"  Tags: {tags}\n"
                f"  {desc}"
            )

        if not parts:
            return FeedResult(feed_name=self.name, raw_text="No articles found in BleepingComputer RSS feed")

        return FeedResult(feed_name=self.name, raw_text="\n\n".join(parts))
