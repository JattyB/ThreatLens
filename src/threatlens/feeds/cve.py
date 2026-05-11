"""NVD (National Vulnerability Database) feed connector using NVD API v2."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx

from threatlens.feeds.base import ThreatFeed
from threatlens.models import FeedEntry, FeedResult, Severity

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _cvss_to_severity(score: float | None, severity_str: str) -> Severity:
    """Map CVSS score or severity string to our Severity enum."""
    if severity_str:
        mapping = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW,
        }
        result = mapping.get(severity_str.upper())
        if result:
            return result
    if score is None:
        return Severity.INFO
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.INFO


class NVDFeed(ThreatFeed):
    """Fetches recent CVEs from the NIST National Vulnerability Database."""

    name = "nvd"
    description = "NIST NVD CVE feed (API v2.0)"

    def fetch(self, days: int = 7, limit: int = 15, keyword: str = "") -> FeedResult:
        now = datetime.now(tz=timezone.utc)
        start = now - timedelta(days=days)

        params: dict = {
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": min(limit, 50),
        }
        if keyword:
            params["keywordSearch"] = keyword

        try:
            response = httpx.get(NVD_API_URL, params=params, timeout=30)
            response.raise_for_status()
            data = response.json()
        except Exception as e:
            return FeedResult(feed_name=self.name, raw_text=f"Error fetching NVD: {e}")

        vulnerabilities = data.get("vulnerabilities", [])
        entries: list[FeedEntry] = []
        text_lines: list[str] = []

        for vuln in vulnerabilities[:limit]:
            cve = vuln.get("cve", {})
            cve_id = cve.get("id", "")

            # Extract English description
            descriptions = cve.get("descriptions", [])
            description = next(
                (d["value"] for d in descriptions if d.get("lang") == "en"),
                "No description available",
            )

            # Extract CVSS score and severity
            metrics = cve.get("metrics", {})
            score: float | None = None
            severity_str = ""

            for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                metric_list = metrics.get(metric_key, [])
                if metric_list:
                    cvss_data = metric_list[0].get("cvssData", {})
                    score = cvss_data.get("baseScore")
                    severity_str = cvss_data.get("baseSeverity", "")
                    if not severity_str and metric_key == "cvssMetricV2":
                        severity_str = metric_list[0].get("baseSeverity", "")
                    break

            severity = _cvss_to_severity(score, severity_str)
            entries.append(FeedEntry(
                cve_id=cve_id,
                severity=severity,
                cvss_score=score,
                description=description,
            ))

            score_str = f"CVSS {score:.1f}" if score else "N/A"
            text_lines.append(
                f"{cve_id} [{severity.value.upper()}] ({score_str}): {description}"
            )

        raw_text = (
            f"NVD CVE Feed — last {days} day(s)"
            + (f", keyword: {keyword}" if keyword else "")
            + f"\n\n"
            + "\n\n".join(text_lines)
        ) if text_lines else "No CVEs found for the specified criteria."

        return FeedResult(feed_name=self.name, raw_text=raw_text, entries=entries)
