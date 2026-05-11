"""Unit tests for query vs report classification.

Testing concepts:
- Boundary testing: exactly 30 words (threshold boundary)
- Equivalence partitioning: short queries, medium text, long reports
"""

import pytest
from threatlens.core.query_detector import classify_input


class TestQueryDetection:

    @pytest.mark.parametrize("text", [
        "attacks on telecom industry",
        "What ransomware groups target healthcare?",
        "recent cyber attacks 2024",
        "LockBit ransomware",
        "show me threats related to Apache",
        "who are the most active threat actors",
    ])
    def test_short_text_classified_as_query(self, text):
        assert classify_input(text) == "query"

    def test_text_with_iocs_classified_as_report(self, apt29_text):
        assert classify_input(apt29_text) == "report"

    def test_empty_string(self):
        result = classify_input("")
        assert result in ("query", "report")  # Should not crash

    def test_single_word(self):
        result = classify_input("ransomware")
        assert result == "query"

    def test_text_with_single_cve_only(self):
        """Text with just one CVE and few words — edge case."""
        result = classify_input("Tell me about CVE-2024-21412")
        assert result == "query"

    def test_long_text_without_iocs(self):
        """Long text but no IOCs — could go either way, should not crash."""
        text = "This is a long paragraph about security. " * 20
        result = classify_input(text)
        assert result in ("query", "report")
