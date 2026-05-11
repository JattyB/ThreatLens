"""Integration test for the full analysis pipeline (without LLM).

Tests the complete flow: text -> IOC extraction -> ATT&CK mapping -> report
Uses analyze_without_llm() to avoid API calls in tests.
"""

import pytest
from threatlens.core.analyzer import ThreatAnalyzer
from threatlens.models import IOCType


class TestAnalysisPipeline:

    def test_full_pipeline_produces_report(self, apt29_text):
        analyzer = ThreatAnalyzer()
        report = analyzer.analyze_without_llm(text=apt29_text, source="test")
        assert report.id is not None
        assert len(report.iocs) > 0
        assert len(report.attck_techniques) > 0

    def test_pipeline_extracts_correct_iocs(self, apt29_text):
        analyzer = ThreatAnalyzer()
        report = analyzer.analyze_without_llm(text=apt29_text, source="test")
        ioc_types = {i.ioc_type for i in report.iocs}
        assert IOCType.IPV4 in ioc_types
        assert IOCType.CVE in ioc_types

    def test_pipeline_with_minimal_input(self, minimal_text):
        analyzer = ThreatAnalyzer()
        report = analyzer.analyze_without_llm(text=minimal_text, source="test")
        assert report is not None  # Should not crash

    def test_pipeline_with_no_iocs(self, no_ioc_text):
        analyzer = ThreatAnalyzer()
        report = analyzer.analyze_without_llm(text=no_ioc_text, source="test")
        assert report is not None
        assert len(report.iocs) == 0
