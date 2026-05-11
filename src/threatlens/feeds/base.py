"""Abstract base class for threat intelligence feed connectors."""

from __future__ import annotations

from abc import ABC, abstractmethod

from threatlens.models import FeedResult


class ThreatFeed(ABC):
    """Base class for all threat feed connectors.

    Subclass this and implement `fetch()` to add a new feed.
    Register it in feeds/__init__.py under FEED_REGISTRY.
    """

    name: str = ""
    description: str = ""

    @abstractmethod
    def fetch(self, days: int = 7, limit: int = 15, keyword: str = "") -> FeedResult:
        """Fetch data from the feed.

        Args:
            days: How many days back to look (where applicable).
            limit: Maximum number of entries to return.
            keyword: Optional keyword filter (where applicable).

        Returns:
            FeedResult with raw_text for LLM analysis and structured entries.
        """
        ...
