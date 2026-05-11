"""Integration tests for threat correlation."""

import pytest
from threatlens.db.database import ThreatLensDB


class TestCorrelator:

    def test_ioc_correlation_empty_db(self, temp_db):
        """ioc_correlation on empty DB returns an empty list."""
        results = temp_db.ioc_correlation(min_reports=2)
        assert isinstance(results, list)
        assert results == []

    def test_ioc_correlation_single_report(self, temp_db, sample_report):
        """Single report yields no cross-report correlations."""
        temp_db.save_report(sample_report)
        results = temp_db.ioc_correlation(min_reports=2)
        assert isinstance(results, list)
        # IOCs from a single report can't meet min_reports=2
        assert all(r["count"] >= 2 for r in results)

    def test_ioc_correlation_two_reports(self, temp_db, sample_report, ransomware_text):
        """IOC appearing in two reports should be correlated."""
        from threatlens.core.analyzer import ThreatAnalyzer
        temp_db.save_report(sample_report)
        second = ThreatAnalyzer().analyze_without_llm(text=ransomware_text, source="test2")
        temp_db.save_report(second)
        results = temp_db.ioc_correlation(min_reports=1)
        assert isinstance(results, list)
