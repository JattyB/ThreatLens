"""Unit tests for report generation (Markdown, JSON)."""

import json
import pytest
from threatlens.output.reporter import to_markdown, to_json


class TestMarkdownReport:

    def test_contains_title(self, sample_report):
        md = to_markdown(sample_report)
        assert sample_report.title in md

    def test_contains_severity(self, sample_report):
        md = to_markdown(sample_report)
        assert "CRITICAL" in md

    def test_contains_ioc_table(self, sample_report):
        md = to_markdown(sample_report)
        assert "| Type" in md  # Table header
        assert "198.51.100.23" in md

    def test_contains_recommendations(self, sample_report):
        md = to_markdown(sample_report)
        assert "Recommendations" in md


class TestJSONReport:

    def test_valid_json(self, sample_report):
        js = to_json(sample_report)
        parsed = json.loads(js)
        assert parsed["id"] == "test1234"

    def test_roundtrip(self, sample_report):
        js = to_json(sample_report)
        parsed = json.loads(js)
        assert len(parsed["iocs"]) == len(sample_report.iocs)
