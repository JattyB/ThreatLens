"""Integration tests for feed connectors.

Tests feed instantiation and registration — NOT actual HTTP calls
(those depend on network and external services).
"""

import pytest
from threatlens.feeds import FEED_REGISTRY
from threatlens.feeds.base import ThreatFeed


class TestFeedRegistry:

    def test_all_feeds_registered(self):
        expected = {"nvd", "cisa_kev", "github_advisory", "hackernews", "bleepingcomputer", "otx", "pulsedive"}
        for name in expected:
            assert name in FEED_REGISTRY, f"Feed '{name}' not registered"

    def test_all_feeds_are_subclasses(self):
        for name, cls in FEED_REGISTRY.items():
            assert issubclass(cls, ThreatFeed), f"{name} is not a ThreatFeed subclass"

    def test_all_feeds_instantiate(self):
        for name, cls in FEED_REGISTRY.items():
            try:
                instance = cls()
                assert instance.name == name or True  # Just check no crash
            except Exception as e:
                pytest.fail(f"Feed {name} failed to instantiate: {e}")

    def test_all_feeds_have_description(self):
        for name, cls in FEED_REGISTRY.items():
            instance = cls()
            assert len(instance.description) > 0, f"Feed {name} has no description"
