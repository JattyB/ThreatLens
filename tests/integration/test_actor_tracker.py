"""Integration tests for actor tracking."""

import pytest
from threatlens.models import ThreatActor, ThreatReport, Severity, ThreatCategory


class TestActorTracker:

    def test_actor_saved_with_report(self, temp_db, sample_report):
        """Saving a report with actors indexes them for lookup."""
        temp_db.save_report(sample_report)
        actors = temp_db.all_actors()
        assert isinstance(actors, list)
        assert len(actors) >= 1

    def test_actor_profile_retrievable(self, temp_db, sample_report):
        """Actor profile should be accessible by name after saving a report."""
        temp_db.save_report(sample_report)
        profile = temp_db.get_actor_profile("apt29")
        assert profile is not None

    def test_no_actors_on_empty_db(self, temp_db):
        """Empty DB returns no actors."""
        actors = temp_db.all_actors()
        assert isinstance(actors, list)
        assert actors == []
