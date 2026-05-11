"""Unit tests for Pydantic data models.

Testing concepts:
- Validation testing: ensure Pydantic rejects invalid data
- Serialization round-trip: model -> JSON -> model
- Computed property testing
"""

import pytest
from datetime import datetime
from threatlens.models import (
    IOC, IOCType, ThreatReport, Severity, ThreatCategory,
    ThreatActor, ATTCKTechnique,
)


class TestIOCModel:

    def test_valid_ioc(self):
        ioc = IOC(value="192.168.1.1", ioc_type=IOCType.IPV4, confidence=0.9)
        assert ioc.value == "192.168.1.1"

    def test_confidence_bounds(self):
        """Confidence must be between 0 and 1."""
        with pytest.raises(Exception):
            IOC(value="test", ioc_type=IOCType.DOMAIN, confidence=1.5)
        with pytest.raises(Exception):
            IOC(value="test", ioc_type=IOCType.DOMAIN, confidence=-0.1)

    def test_default_confidence(self):
        ioc = IOC(value="test.com", ioc_type=IOCType.DOMAIN)
        assert ioc.confidence == 0.9  # Default value


class TestThreatReport:

    def test_ioc_counts_property(self, sample_report):
        counts = sample_report.ioc_counts
        assert isinstance(counts, dict)
        assert counts.get("ipv4", 0) >= 1
        assert counts.get("sha256", 0) >= 1

    def test_serialization_roundtrip(self, sample_report):
        """Serialize to JSON and deserialize back — data should be preserved."""
        json_str = sample_report.model_dump_json()
        restored = ThreatReport.model_validate_json(json_str)
        assert restored.id == sample_report.id
        assert restored.title == sample_report.title
        assert len(restored.iocs) == len(sample_report.iocs)
        assert restored.severity == sample_report.severity

    def test_empty_report(self):
        """Report with minimal fields should not crash."""
        report = ThreatReport(
            id="empty", title="Empty", source="test",
        )
        assert report.iocs == []
        assert report.attck_techniques == []
        assert report.ioc_counts == {}
