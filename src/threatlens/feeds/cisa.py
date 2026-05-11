"""CISA Known Exploited Vulnerabilities feed."""

from __future__ import annotations

import httpx

from threatlens.feeds.base import ThreatFeed
from threatlens.models import FeedResult


class CISAKEVFeed(ThreatFeed):
    name = "cisa_kev"
    description = "CISA Known Exploited Vulnerabilities — actively exploited CVEs"

    def fetch(self, limit: int = 20, **kwargs) -> FeedResult:
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        try:
            response = httpx.get(url, timeout=30, follow_redirects=True)
            response.raise_for_status()
            data = response.json()
        except httpx.TimeoutException:
            return FeedResult(feed_name=self.name, raw_text="Error fetching CISA KEV: request timed out")
        except httpx.HTTPStatusError as e:
            return FeedResult(feed_name=self.name, raw_text=f"Error fetching CISA KEV: HTTP {e.response.status_code}")
        except Exception as e:
            return FeedResult(feed_name=self.name, raw_text=f"Error fetching CISA KEV: {e}")

        vulnerabilities = data.get("vulnerabilities", [])
        vulnerabilities.sort(key=lambda x: x.get("dateAdded", ""), reverse=True)

        raw_parts = []
        for vuln in vulnerabilities[:limit]:
            cve_id = vuln.get("cveID", "N/A")
            vendor = vuln.get("vendorProject", "N/A")
            product = vuln.get("product", "N/A")
            name = vuln.get("vulnerabilityName", "N/A")
            description = vuln.get("shortDescription", "N/A")
            action = vuln.get("requiredAction", "N/A")
            due_date = vuln.get("dueDate", "N/A")
            date_added = vuln.get("dateAdded", "N/A")
            known_ransomware = vuln.get("knownRansomwareCampaignUse", "Unknown")

            raw_parts.append(
                f"[CISA KEV] {cve_id}: {name}\n"
                f"  Vendor: {vendor} | Product: {product}\n"
                f"  Description: {description}\n"
                f"  Required Action: {action}\n"
                f"  Ransomware Use: {known_ransomware}\n"
                f"  Added: {date_added} | Due: {due_date}"
            )

        if not raw_parts:
            return FeedResult(feed_name=self.name, raw_text="No recent vulnerabilities found in CISA KEV catalog")

        return FeedResult(feed_name=self.name, raw_text="\n\n".join(raw_parts))
