"""Shared test fixtures and utilities.

This module demonstrates the pytest fixture pattern — reusable test setup
that is injected into test functions by name. Fixtures handle:
- Sample data creation (threat reports, IOCs, text samples)
- Temporary database setup/teardown
- Mock objects for external services
"""

import os
import tempfile
from datetime import datetime
from pathlib import Path

import pytest

from threatlens.models import (
    ATTCKTechnique, IOC, IOCType, Severity,
    ThreatActor, ThreatCategory, ThreatReport,
)


# ---------------------------------------------------------------------------
# Sample text fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def apt29_text():
    """Full APT29 threat advisory text from samples."""
    sample_path = Path(__file__).parent.parent / "samples" / "apt29_advisory.txt"
    if sample_path.exists():
        return sample_path.read_text(encoding="utf-8")
    return (
        "APT29 (Cozy Bear) conducted spearphishing campaign targeting financial "
        "institutions. Exploited CVE-2024-21412 and CVE-2024-21351. C2 servers at "
        "198.51.100.23 and 203.0.113.45. Domains: evil-finance-update.com and "
        "cdn-regulatory.xyz. Used PowerShell for execution, Mimikatz for credential "
        "dumping from LSASS. Lateral movement via PsExec and WinRM. Data exfiltrated "
        "through DNS tunneling. SHA256: a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
        "e5f6a1b2c3d4e5f6a1b2. Registry persistence at "
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\SecurityHealthService. "
        "Contact: operator@evil-finance-update.com"
    )


@pytest.fixture
def ransomware_text():
    """Sample ransomware report for cross-test correlation."""
    return (
        "LockBit 3.0 ransomware campaign targeting manufacturing sector. "
        "Initial access via RDP brute force from 45.33.32.156. Deployed ransomware "
        "payload with SHA256: deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
        "deadbeefdeadbeefdeadbeef. Encrypted files with .lockbit extension. "
        "Ransom note demands payment to bitcoin address. Deleted shadow copies using "
        "vssadmin delete shadows. CVE-2023-27350 exploited for PrintNightmare. "
        "C2 domain: lockbit-payment.onion. Exfiltrated 500GB via MEGA cloud storage. "
        "Disabled Windows Defender before encryption."
    )


@pytest.fixture
def minimal_text():
    """Minimal text with just one IOC."""
    return "Found suspicious IP 192.168.1.100 in the logs."


@pytest.fixture
def no_ioc_text():
    """Text with no IOCs at all."""
    return "The weather is nice today and security is important for everyone."


@pytest.fixture
def query_text():
    """Natural language query (not a report)."""
    return "What ransomware groups target the healthcare industry?"


@pytest.fixture
def defanged_text():
    """Text with various defanging formats."""
    return (
        "C2 at 198.51.100[.]23 and hxxps://evil[.]com/payload.exe "
        "Also found 10.0.0[.]1 and hxxp://malware[.]xyz/dropper"
    )


# ---------------------------------------------------------------------------
# Model fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def sample_iocs():
    """Pre-built list of IOC objects for testing."""
    return [
        IOC(value="198.51.100.23", ioc_type=IOCType.IPV4, context="C2 server", confidence=0.9),
        IOC(value="evil-finance-update.com", ioc_type=IOCType.DOMAIN, context="C2 domain", confidence=0.9),
        IOC(value="a" * 64, ioc_type=IOCType.SHA256, context="Malware hash", confidence=0.9),
        IOC(value="CVE-2024-21412", ioc_type=IOCType.CVE, context="SmartScreen bypass", confidence=0.9),
        IOC(value="operator@evil.com", ioc_type=IOCType.EMAIL, context="Actor email", confidence=0.9),
    ]


@pytest.fixture
def sample_techniques():
    """Pre-built list of ATT&CK technique objects."""
    return [
        ATTCKTechnique(technique_id="T1566.001", name="Spearphishing Attachment", tactic="Initial Access", relevance="Test"),
        ATTCKTechnique(technique_id="T1059.001", name="PowerShell", tactic="Execution", relevance="Test"),
        ATTCKTechnique(technique_id="T1003.001", name="LSASS Dump", tactic="Credential Access", relevance="Test"),
    ]


@pytest.fixture
def sample_report(sample_iocs, sample_techniques):
    """Pre-built ThreatReport for testing output/export functions."""
    return ThreatReport(
        id="test1234",
        title="Test APT29 Analysis",
        source="test",
        raw_text="Test threat advisory text",
        timestamp=datetime(2025, 3, 15, 12, 0, 0),
        summary="APT29 conducted spearphishing targeting financial institutions.",
        severity=Severity.CRITICAL,
        category=ThreatCategory.APT,
        threat_actors=[
            ThreatActor(name="APT29", aliases=["Cozy Bear", "The Dukes"], motivation="Espionage", country="Russia"),
        ],
        iocs=sample_iocs,
        attck_techniques=sample_techniques,
        cve_ids=["CVE-2024-21412", "CVE-2024-21351"],
        affected_products=["Microsoft Windows", "Microsoft Office"],
        recommendations=[
            "Block listed IOCs at network perimeter",
            "Enable PowerShell script block logging",
            "Restrict macro execution",
        ],
        detection_rules=["Monitor for encoded PowerShell commands"],
    )


# ---------------------------------------------------------------------------
# Database fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def temp_db_path():
    """Create a temporary database file path. Cleaned up after test."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    yield path
    try:
        os.unlink(path)
    except OSError:
        pass


@pytest.fixture
def temp_db(temp_db_path):
    """Create a temporary ThreatLensDB instance."""
    from threatlens.db.database import ThreatLensDB
    db = ThreatLensDB(db_path=temp_db_path)
    yield db
    db.close()
