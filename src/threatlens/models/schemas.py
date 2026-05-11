"""Pydantic models for type-safe data flow across ThreatLens."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class IOCType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    CVE = "cve"
    FILE_PATH = "file_path"
    REGISTRY_KEY = "registry_key"
    MUTEX = "mutex"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ThreatCategory(str, Enum):
    MALWARE = "malware"
    RANSOMWARE = "ransomware"
    PHISHING = "phishing"
    APT = "apt"
    EXPLOIT = "exploit"
    BOTNET = "botnet"
    DATA_BREACH = "data_breach"
    DDOS = "ddos"
    SUPPLY_CHAIN = "supply_chain"
    INSIDER_THREAT = "insider_threat"
    UNKNOWN = "unknown"


class IOC(BaseModel):
    value: str
    ioc_type: IOCType
    context: str = ""
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)


class ATTCKTechnique(BaseModel):
    technique_id: str
    name: str
    tactic: str
    relevance: str = ""


class ThreatActor(BaseModel):
    name: str
    aliases: list[str] = []
    motivation: str = ""
    country: str = ""


class ThreatReport(BaseModel):
    id: str
    title: str
    source: str
    raw_text: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    summary: str = ""
    severity: Severity = Severity.INFO
    category: ThreatCategory = ThreatCategory.UNKNOWN
    threat_actors: list[ThreatActor] = []
    iocs: list[IOC] = []
    attck_techniques: list[ATTCKTechnique] = []
    cve_ids: list[str] = []
    affected_products: list[str] = []
    recommendations: list[str] = []
    detection_rules: list[str] = []
    yara_rule: str = ""
    sigma_rules: list[str] = []
    correlation_results: Optional["CorrelationResult"] = None

    @property
    def ioc_counts(self) -> dict[str, int]:
        """Return a count of IOCs grouped by type."""
        counts: dict[str, int] = {}
        for ioc in self.iocs:
            key = ioc.ioc_type.value
            counts[key] = counts.get(key, 0) + 1
        return counts


class CorrelationMatch(BaseModel):
    ioc_value: str
    ioc_type: str
    seen_count: int
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    related_report_ids: list[str] = []


class CorrelationResult(BaseModel):
    total_correlated: int
    correlations: list[CorrelationMatch] = []


class AnalysisRequest(BaseModel):
    text: str
    source: str = "dashboard"
    use_llm: bool = True


class FeedEntry(BaseModel):
    cve_id: str = ""
    severity: Severity = Severity.INFO
    cvss_score: Optional[float] = None
    description: str = ""


class FeedResult(BaseModel):
    feed_name: str
    raw_text: str = ""
    entries: list[FeedEntry] = []
