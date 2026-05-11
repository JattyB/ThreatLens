"""GitHub Security Advisories feed."""

from __future__ import annotations

import httpx

from threatlens.feeds.base import ThreatFeed
from threatlens.models import FeedResult


class GitHubAdvisoryFeed(ThreatFeed):
    name = "github_advisory"
    description = "GitHub Security Advisories — open source vulnerability reports"

    def fetch(self, limit: int = 15, **kwargs) -> FeedResult:
        url = "https://api.github.com/advisories"
        params = {
            "per_page": min(limit, 30),
            "sort": "published",
            "direction": "desc",
        }
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        try:
            response = httpx.get(url, params=params, headers=headers, timeout=30, follow_redirects=True)
            response.raise_for_status()
            data = response.json()
        except httpx.TimeoutException:
            return FeedResult(feed_name=self.name, raw_text="Error fetching GitHub Advisories: request timed out")
        except httpx.HTTPStatusError as e:
            return FeedResult(
                feed_name=self.name,
                raw_text=f"Error fetching GitHub Advisories: HTTP {e.response.status_code}",
            )
        except Exception as e:
            return FeedResult(feed_name=self.name, raw_text=f"Error fetching GitHub Advisories: {e}")

        if not isinstance(data, list):
            return FeedResult(feed_name=self.name, raw_text="Error fetching GitHub Advisories: unexpected response format")

        raw_parts = []
        for advisory in data:
            ghsa_id = advisory.get("ghsa_id", "N/A")
            cve_id = advisory.get("cve_id") or "N/A"
            summary = advisory.get("summary", "N/A")
            description = (advisory.get("description") or "")[:500]
            adv_severity = advisory.get("severity", "N/A")
            published = (advisory.get("published_at") or "N/A")[:10]

            packages = []
            for vuln in advisory.get("vulnerabilities", []):
                pkg = vuln.get("package", {})
                pkg_name = pkg.get("name", "unknown")
                ecosystem = pkg.get("ecosystem", "unknown")
                packages.append(f"{ecosystem}/{pkg_name}")

            raw_parts.append(
                f"[GitHub Advisory] {ghsa_id} / {cve_id}\n"
                f"  Severity: {adv_severity} | Published: {published}\n"
                f"  Summary: {summary}\n"
                f"  Affected: {', '.join(packages[:5]) or 'N/A'}\n"
                f"  Description: {description}"
            )

        if not raw_parts:
            return FeedResult(feed_name=self.name, raw_text="No recent advisories found on GitHub")

        return FeedResult(feed_name=self.name, raw_text="\n\n".join(raw_parts))
