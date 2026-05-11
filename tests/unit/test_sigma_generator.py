"""Unit tests for Sigma rule generation."""

import pytest
import yaml
from threatlens.rules.sigma_generator import generate_sigma_rules


class TestSigmaGeneration:

    def test_generates_valid_yaml(self, sample_report):
        rules = generate_sigma_rules(sample_report)
        for rule_str in rules:
            parsed = yaml.safe_load(rule_str)
            assert isinstance(parsed, dict), "Each rule must be valid YAML"

    def test_has_required_fields(self, sample_report):
        rules = generate_sigma_rules(sample_report)
        for rule_str in rules:
            parsed = yaml.safe_load(rule_str)
            assert "title" in parsed
            assert "detection" in parsed
            assert "logsource" in parsed

    def test_severity_mapping(self, sample_report):
        rules = generate_sigma_rules(sample_report)
        for rule_str in rules:
            parsed = yaml.safe_load(rule_str)
            level = parsed.get("level", "")
            assert level in ("critical", "high", "medium", "low", "informational")
