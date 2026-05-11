"""Edge case tests for malformed and extreme inputs.

Testing concepts:
- Robustness testing: tool should never crash on bad input
- Boundary testing: empty, huge, special characters
- Security testing: inputs that could cause regex DoS (ReDoS)
"""

import pytest
from threatlens.core.ioc_extractor import extract_iocs
from threatlens.core.attck_mapper import map_to_attck


class TestMalformedInputs:

    def test_empty_string(self):
        assert extract_iocs("") == []
        assert map_to_attck("") == []

    def test_none_like_strings(self):
        assert extract_iocs("None") == []
        assert extract_iocs("null") == []
        assert extract_iocs("undefined") == []

    def test_only_whitespace(self):
        assert extract_iocs("   \n\t\n   ") == []

    def test_only_special_characters(self):
        assert extract_iocs("!@#$%^&*()_+-=[]{}|;':\",./<>?") == []

    def test_very_long_input(self):
        """10,000 words of text should not crash or hang."""
        text = "The quick brown fox 192.168.1.1 jumps over. " * 2500
        iocs = extract_iocs(text)
        assert isinstance(iocs, list)

    def test_unicode_input(self):
        text = "攻击者使用了 192.168.1.100 进行攻击 CVE-2024-1234"
        iocs = extract_iocs(text)
        # Should still extract the IP and CVE even with unicode text
        assert len(iocs) >= 1

    def test_mixed_encodings(self):
        text = "Server at 10.0.0.1 — also café résumé naïve"
        iocs = extract_iocs(text)
        assert len(iocs) >= 1

    def test_repeated_iocs(self):
        """Same IOC repeated 1000 times should deduplicate to 1."""
        text = "198.51.100.23 " * 1000
        iocs = extract_iocs(text)
        ips = [i for i in iocs if i.value == "198.51.100.23"]
        assert len(ips) == 1
