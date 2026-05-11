"""Unit tests for IOC extraction.

Testing concepts demonstrated:
- Parameterized tests: same test logic, different inputs
- Boundary testing: exact hash lengths (31, 32, 33 chars)
- Negative testing: inputs that should NOT produce matches
- Regression tests: specific bugs that were fixed
"""

import pytest
from threatlens.core.ioc_extractor import extract_iocs, refang
from threatlens.models import IOCType


class TestRefang:
    """Test defanged IOC normalization."""

    @pytest.mark.parametrize("defanged,expected", [
        ("192.168.1[.]1", "192.168.1.1"),
        ("evil[.]com", "evil.com"),
        ("test[.]example[.]com", "test.example.com"),
    ])
    def test_dot_defang(self, defanged, expected):
        assert expected in refang(defanged)

    @pytest.mark.parametrize("defanged,expected", [
        ("hxxps://evil.com", "https://evil.com"),
        ("hxxp://test.com", "http://test.com"),
        ("HXXPS://UPPER.COM", "HTTPS://UPPER.COM"),
    ])
    def test_protocol_defang(self, defanged, expected):
        result = refang(defanged)
        assert expected.lower() in result.lower()

    def test_combined_defang(self):
        result = refang("hxxps://evil[.]com/payload")
        assert "https://evil.com/payload" in result


class TestIPv4Extraction:
    """Test IPv4 address extraction with boundary cases."""

    def test_valid_ipv4(self, apt29_text):
        iocs = extract_iocs(apt29_text)
        ips = [i for i in iocs if i.ioc_type == IOCType.IPV4]
        values = {ip.value for ip in ips}
        assert "198.51.100.23" in values
        assert len(ips) >= 2, "Should find at least 2 IPv4 addresses"

    @pytest.mark.parametrize("ip", ["127.0.0.1", "0.0.0.0", "255.255.255.255"])
    def test_false_positive_ips_skipped(self, ip):
        """Known false-positive IPs should be filtered out."""
        iocs = extract_iocs(f"Server at {ip}")
        ips = [i for i in iocs if i.ioc_type == IOCType.IPV4]
        assert len(ips) == 0

    def test_invalid_octets_rejected(self):
        """Values > 255 in an octet are not valid IPs."""
        iocs = extract_iocs("Address 999.999.999.999")
        ips = [i for i in iocs if i.ioc_type == IOCType.IPV4]
        assert len(ips) == 0

    def test_ip_in_url_context(self):
        """IP inside a URL should still be extractable."""
        iocs = extract_iocs("Downloaded from http://198.51.100.23/malware.exe")
        ips = [i for i in iocs if i.ioc_type == IOCType.IPV4]
        assert any(ip.value == "198.51.100.23" for ip in ips)


class TestHashExtraction:
    """Test hash extraction with disambiguation.

    Critical invariant: A SHA-256 hash (64 chars) must NOT be double-counted
    as a SHA-1 (40 chars) or MD5 (32 chars). We test this because the regex
    patterns overlap — a 64-char hex string contains substrings that match
    the 40-char and 32-char patterns.
    """

    def test_sha256_extracted_correctly(self):
        sha = "a" * 64
        iocs = extract_iocs(f"SHA256: {sha}")
        assert any(i.ioc_type == IOCType.SHA256 and i.value == sha for i in iocs)

    def test_sha256_not_counted_as_md5(self):
        """Regression test: SHA-256 should not also match as MD5."""
        sha = "b" * 64
        iocs = extract_iocs(f"Hash: {sha}")
        md5s = [i for i in iocs if i.ioc_type == IOCType.MD5]
        assert len(md5s) == 0, "SHA-256 was incorrectly matched as MD5"

    def test_sha256_not_counted_as_sha1(self):
        """Regression test: SHA-256 should not also match as SHA-1."""
        sha = "c" * 64
        iocs = extract_iocs(f"Hash: {sha}")
        sha1s = [i for i in iocs if i.ioc_type == IOCType.SHA1]
        assert len(sha1s) == 0, "SHA-256 was incorrectly matched as SHA-1"

    def test_md5_exact_32_chars(self):
        md5 = "d" * 32
        iocs = extract_iocs(f"MD5: {md5}")
        md5s = [i for i in iocs if i.ioc_type == IOCType.MD5]
        assert len(md5s) == 1

    def test_sha1_exact_40_chars(self):
        sha1 = "e" * 40
        iocs = extract_iocs(f"SHA1: {sha1}")
        sha1s = [i for i in iocs if i.ioc_type == IOCType.SHA1]
        assert len(sha1s) == 1

    @pytest.mark.parametrize("length", [31, 33, 39, 41, 63, 65])
    def test_wrong_length_hex_not_matched(self, length):
        """Hex strings that don't match exact hash lengths should be ignored."""
        hex_str = "f" * length
        iocs = extract_iocs(f"Value: {hex_str}")
        hashes = [i for i in iocs if i.ioc_type in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256)]
        assert len(hashes) == 0, f"Length {length} hex matched as hash incorrectly"


class TestCVEExtraction:

    @pytest.mark.parametrize("cve", [
        "CVE-2024-21412",
        "CVE-2023-44487",
        "CVE-2021-44228",  # Log4Shell
        "CVE-2017-0144",   # EternalBlue
    ])
    def test_known_cves(self, cve):
        iocs = extract_iocs(f"Exploiting {cve} in the wild")
        cves = [i for i in iocs if i.ioc_type == IOCType.CVE]
        assert any(i.value == cve for i in cves)

    def test_multiple_cves_in_text(self, apt29_text):
        iocs = extract_iocs(apt29_text)
        cves = [i for i in iocs if i.ioc_type == IOCType.CVE]
        assert len(cves) >= 2

    def test_case_insensitive_cve(self):
        iocs = extract_iocs("Found cve-2024-1234 in the report")
        cves = [i for i in iocs if i.ioc_type == IOCType.CVE]
        assert len(cves) == 1


class TestDeduplication:
    """Test that duplicate IOCs are removed."""

    def test_duplicate_ips_deduplicated(self):
        text = "Server at 10.0.0.1 and again at 10.0.0.1 and once more 10.0.0.1"
        iocs = extract_iocs(text)
        ips = [i for i in iocs if i.ioc_type == IOCType.IPV4]
        assert len(ips) == 1

    def test_case_insensitive_dedup(self):
        text = "Domain EVIL.COM and evil.com should be one"
        iocs = extract_iocs(text)
        domains = [i for i in iocs if i.ioc_type == IOCType.DOMAIN]
        assert len(domains) == 1


class TestFullAdvisory:
    """Integration-style test using realistic input."""

    def test_comprehensive_extraction(self, apt29_text):
        iocs = extract_iocs(apt29_text)
        types_found = {i.ioc_type for i in iocs}

        assert IOCType.IPV4 in types_found, "Should find IPv4 addresses"
        assert IOCType.DOMAIN in types_found, "Should find domains"
        assert IOCType.SHA256 in types_found, "Should find SHA-256 hashes"
        assert IOCType.CVE in types_found, "Should find CVE IDs"
        assert IOCType.EMAIL in types_found, "Should find email addresses"

        # Verify no duplicates
        values = [i.value.lower() for i in iocs]
        assert len(values) == len(set(values)), "IOC list contains duplicates"

    def test_confidence_scores_set(self, apt29_text):
        """All regex-extracted IOCs should have 0.9 confidence."""
        iocs = extract_iocs(apt29_text)
        for ioc in iocs:
            assert ioc.confidence == 0.9

    def test_context_populated(self, apt29_text):
        """Each IOC should have surrounding context captured."""
        iocs = extract_iocs(apt29_text)
        for ioc in iocs:
            assert len(ioc.context) > 0, f"IOC {ioc.value} has no context"
