"""Unit tests for YARA rule generation.

Testing concepts:
- Output validation: generated rules must have correct syntax
- Content verification: IOCs must appear in the rule
"""

import pytest
from threatlens.rules.yara_generator import generate_yara_rule, validate_yara_syntax


class TestYARAGeneration:

    def test_rule_has_required_sections(self, sample_report):
        rule = generate_yara_rule(sample_report)
        assert "rule " in rule, "Must have rule keyword"
        assert "meta:" in rule, "Must have meta section"
        assert "condition:" in rule, "Must have condition section"

    def test_rule_contains_iocs(self, sample_report):
        rule = generate_yara_rule(sample_report)
        assert "198.51.100.23" in rule, "IP should appear in rule"

    def test_balanced_braces(self, sample_report):
        rule = generate_yara_rule(sample_report)
        assert rule.count("{") == rule.count("}"), "Braces must be balanced"

    def test_syntax_validation_passes(self, sample_report):
        rule = generate_yara_rule(sample_report)
        is_valid, msg = validate_yara_syntax(rule)
        assert is_valid, f"Syntax validation failed: {msg}"

    def test_empty_report_no_crash(self):
        """Report with no IOCs should still produce a valid (empty) rule or empty string."""
        from threatlens.models import ThreatReport
        empty = ThreatReport(id="empty", title="Empty", source="test")
        result = generate_yara_rule(empty)
        assert isinstance(result, str)  # Should not crash
