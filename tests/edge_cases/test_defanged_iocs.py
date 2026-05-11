"""Edge case tests for various defanging formats used in threat reports."""

import pytest
from threatlens.core.ioc_extractor import extract_iocs
from threatlens.models import IOCType


class TestDefangedFormats:

    @pytest.mark.parametrize("defanged,expected_ip", [
        ("198.51.100[.]23", "198.51.100.23"),
        ("198[.]51[.]100[.]23", "198.51.100.23"),
        ("198.51.100[.]23", "198.51.100.23"),
    ])
    def test_defanged_ips(self, defanged, expected_ip):
        iocs = extract_iocs(f"C2 at {defanged}")
        ips = [i for i in iocs if i.ioc_type == IOCType.IPV4]
        assert any(i.value == expected_ip for i in ips), f"Failed to extract {expected_ip} from {defanged}"

    @pytest.mark.parametrize("defanged", [
        "hxxps://evil[.]com/payload",
        "hxxp://malware[.]xyz/dropper",
    ])
    def test_defanged_urls(self, defanged):
        iocs = extract_iocs(defanged)
        urls_or_domains = [i for i in iocs if i.ioc_type in (IOCType.URL, IOCType.DOMAIN)]
        assert len(urls_or_domains) >= 1, f"Failed to extract from {defanged}"
