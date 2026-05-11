from threatlens.feeds.cisa import CISAKEVFeed
from threatlens.feeds.cve import NVDFeed
from threatlens.feeds.github_advisories import GitHubAdvisoryFeed
from threatlens.feeds.news import BleepingComputerFeed, TheHackerNewsFeed
from threatlens.feeds.otx import AlienVaultOTXFeed
from threatlens.feeds.pulsedive import PulsediveFeed

FEED_REGISTRY: dict = {
    # Vulnerability feeds
    "nvd":             NVDFeed,
    "cisa_kev":        CISAKEVFeed,
    "github_advisory": GitHubAdvisoryFeed,
    # News feeds
    "hackernews":      TheHackerNewsFeed,
    "bleepingcomputer": BleepingComputerFeed,
    # Threat intel feeds
    "otx":             AlienVaultOTXFeed,
    "pulsedive":       PulsediveFeed,
}

__all__ = [
    "FEED_REGISTRY",
    "NVDFeed",
    "CISAKEVFeed",
    "GitHubAdvisoryFeed",
    "TheHackerNewsFeed",
    "BleepingComputerFeed",
    "AlienVaultOTXFeed",
    "PulsediveFeed",
]
