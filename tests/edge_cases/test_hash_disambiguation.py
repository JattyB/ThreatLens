"""Edge case tests for hash length collisions and disambiguation.

The IOC extractor processes hashes in priority order: SHA256 first, then SHA1,
then MD5. This file tests that the priority ordering prevents double-counting.
"""

import pytest
from threatlens.core.ioc_extractor import extract_iocs
from threatlens.models import IOCType


class TestHashDisambiguation:

    def test_64char_hex_is_sha256_only(self):
        sha256 = "a" * 64
        iocs = extract_iocs(f"Hash: {sha256}")
        types = [i.ioc_type for i in iocs]
        assert IOCType.SHA256 in types
        assert IOCType.MD5 not in types
        assert IOCType.SHA1 not in types

    def test_40char_hex_is_sha1_only(self):
        sha1 = "b" * 40
        iocs = extract_iocs(f"Hash: {sha1}")
        types = [i.ioc_type for i in iocs]
        assert IOCType.SHA1 in types
        assert IOCType.MD5 not in types
        assert IOCType.SHA256 not in types

    def test_32char_hex_is_md5_only(self):
        md5 = "c" * 32
        iocs = extract_iocs(f"Hash: {md5}")
        types = [i.ioc_type for i in iocs]
        assert IOCType.MD5 in types
        assert IOCType.SHA1 not in types
        assert IOCType.SHA256 not in types

    @pytest.mark.parametrize("length,expected_type", [
        (32, IOCType.MD5),
        (40, IOCType.SHA1),
        (64, IOCType.SHA256),
    ])
    def test_exact_lengths_match_correct_type(self, length, expected_type):
        hex_val = "d" * length
        iocs = extract_iocs(f"Hash: {hex_val}")
        assert any(i.ioc_type == expected_type and i.value == hex_val for i in iocs)

    def test_multiple_different_hashes_all_extracted(self):
        md5 = "e" * 32
        sha1 = "f" * 40
        sha256 = "a" * 64
        text = f"MD5: {md5} SHA1: {sha1} SHA256: {sha256}"
        iocs = extract_iocs(text)
        types = {i.ioc_type for i in iocs}
        assert IOCType.MD5 in types
        assert IOCType.SHA1 in types
        assert IOCType.SHA256 in types
