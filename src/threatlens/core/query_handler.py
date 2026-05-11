"""Handle natural language threat intelligence queries via DuckDuckGo + Claude."""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone

from threatlens.models import (
    ATTCKTechnique,
    IOC,
    IOCType,
    Severity,
    ThreatActor,
    ThreatCategory,
    ThreatReport,
)

_SECURITY_TERMS = {
    "cyber", "attack", "threat", "malware", "ransomware",
    "vulnerability", "cve", "hack", "breach", "apt", "security",
    "phishing", "exploit", "botnet", "ddos", "intrusion",
}

QUERY_SYSTEM_PROMPT = """You are ThreatLens, a threat intelligence analyst.
The user asked a threat intelligence question. You have been provided with
real, current web search results related to their query.

Analyze the search results and your own knowledge to provide a comprehensive
threat intelligence briefing.

Respond ONLY with valid JSON matching this schema:
{
    "summary": "3-5 sentence executive summary answering the query with current data",
    "severity": "critical|high|medium|low|info",
    "category": "malware|ransomware|phishing|apt|exploit|botnet|data_breach|ddos|supply_chain|insider_threat|unknown",
    "threat_actors": [{"name": "str", "aliases": ["str"], "motivation": "str", "country": "str"}],
    "known_iocs": [{"value": "str", "ioc_type": "ipv4|domain|sha256|cve|url|email|md5|sha1", "context": "str"}],
    "techniques": [{"technique_id": "T1234.001", "name": "str", "tactic": "str", "relevance": "str"}],
    "cve_ids": ["CVE-YYYY-NNNNN"],
    "affected_products": ["str"],
    "recommendations": ["str"],
    "detection_rules": ["str"],
    "industries_targeted": ["str"],
    "recent_campaigns": ["str"]
}

Be factual. Only include IOCs and CVEs that appear in the search results or that
you are highly confident about. Include recent campaigns and dates from the articles.
Prioritize CURRENT information from the search results over older training data."""


class QueryHandler:
    """Handle natural language threat intelligence queries using web search + Claude."""

    def __init__(self, api_key: str | None = None, model: str = "claude-sonnet-4-20250514"):
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.model = model

    def handle_query(self, query: str, source: str = "query") -> ThreatReport:
        """Search the web, then synthesise with Claude into a ThreatReport."""
        search_results = self._web_search(query)

        context = self._build_context(search_results)

        all_search_text = "\n".join(
            f"{r.get('title', '')} {r.get('body', '')}" for r in search_results
        )
        from threatlens.core.ioc_extractor import extract_iocs
        from threatlens.core.attck_mapper import map_to_attck
        regex_iocs       = extract_iocs(all_search_text)
        attck_techniques = map_to_attck(all_search_text)

        llm_result = self._call_llm(query, context)

        return self._build_report(query, source, regex_iocs, attck_techniques, llm_result)

    # ------------------------------------------------------------------
    def _web_search(self, query: str, max_results: int = 15) -> list[dict]:
        """Search DuckDuckGo. Free, no API key needed."""
        try:
            from ddgs import DDGS
        except ImportError:
            try:
                from duckduckgo_search import DDGS
            except ImportError:
                print("[QueryHandler] ddgs not installed. Run: pip install ddgs")
                return []

        query_lower = query.lower()
        has_security = any(t in query_lower for t in _SECURITY_TERMS)
        search_query = query if has_security else f"{query} cyber threat attack"

        try:
            with DDGS() as ddgs:
                return list(ddgs.text(search_query, max_results=max_results))
        except Exception as e:
            print(f"[QueryHandler] Web search failed: {e}")
            return []

    def _build_context(self, results: list[dict]) -> str:
        if not results:
            return "No web search results found. Use your training knowledge."
        parts = []
        for i, r in enumerate(results, 1):
            title = r.get("title", "No title")
            body  = r.get("body", "No description")
            url   = r.get("href", "")
            parts.append(f"[Source {i}] {title}\nURL: {url}\n{body}")
        return "\n\n---\n\n".join(parts)

    def _call_llm(self, query: str, context: str) -> dict:
        if not self.api_key:
            return {
                "summary": "API key not set. Cannot perform AI analysis.",
                "severity": "info",
                "category": "unknown",
            }

        import anthropic
        client = anthropic.Anthropic(api_key=self.api_key)

        prompt = (
            f"User's threat intelligence query: {query}\n\n"
            f"Here are current web search results related to this query:\n\n"
            f"{context}\n\n"
            f"Analyze these results and provide a comprehensive threat intelligence briefing as JSON."
        )

        try:
            response = client.messages.create(
                model=self.model,
                max_tokens=4096,
                system=QUERY_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": prompt}],
            )
            raw = "".join(b.text for b in response.content if b.type == "text")
            cleaned = raw.strip()
            if cleaned.startswith("```"):
                cleaned = cleaned.split("\n", 1)[1]
                cleaned = cleaned.rsplit("```", 1)[0]
            return json.loads(cleaned)
        except json.JSONDecodeError:
            return {
                "summary": raw[:500],
                "severity": "info",
                "category": "unknown",
            }
        except Exception as e:
            return {
                "error": str(e),
                "summary": f"LLM analysis failed: {e}",
                "severity": "info",
                "category": "unknown",
            }

    def _build_report(
        self,
        query: str,
        source: str,
        regex_iocs: list,
        attck_techniques: list,
        llm_result: dict,
    ) -> ThreatReport:
        all_iocs = list(regex_iocs)
        seen_values = {ioc.value.lower() for ioc in regex_iocs}
        for raw_ioc in llm_result.get("known_iocs", []):
            val = raw_ioc.get("value", "")
            if not val or val.lower() in seen_values:
                continue
            try:
                all_iocs.append(IOC(
                    value=val,
                    ioc_type=IOCType(raw_ioc["ioc_type"]),
                    context=raw_ioc.get("context", "From LLM analysis"),
                    confidence=0.7,
                ))
                seen_values.add(val.lower())
            except (ValueError, KeyError):
                continue

        all_techniques = list(attck_techniques)
        seen_ids = {t.technique_id for t in attck_techniques}
        for raw_tech in llm_result.get("techniques", []):
            tid = raw_tech.get("technique_id", "")
            if not tid or tid in seen_ids:
                continue
            try:
                all_techniques.append(ATTCKTechnique(
                    technique_id=tid,
                    name=raw_tech.get("name", ""),
                    tactic=raw_tech.get("tactic", ""),
                    relevance=raw_tech.get("relevance", "From LLM"),
                ))
                seen_ids.add(tid)
            except (ValueError, KeyError):
                continue

        actors: list[ThreatActor] = []
        for raw_actor in llm_result.get("threat_actors", []):
            try:
                actors.append(ThreatActor(
                    name=raw_actor.get("name", "Unknown"),
                    aliases=raw_actor.get("aliases", []),
                    motivation=raw_actor.get("motivation", ""),
                    country=raw_actor.get("country", ""),
                ))
            except (ValueError, KeyError):
                continue

        try:
            severity = Severity(llm_result.get("severity", "info"))
        except ValueError:
            severity = Severity.INFO
        try:
            category = ThreatCategory(llm_result.get("category", "unknown"))
        except ValueError:
            category = ThreatCategory.UNKNOWN

        from threatlens.rules import generate_yara_rule, generate_sigma_rules

        report = ThreatReport(
            id=str(uuid.uuid4())[:8],
            title=f"Intelligence Briefing: {query[:60]}",
            source=source,
            raw_text=query,
            timestamp=datetime.now(timezone.utc),
            summary=llm_result.get("summary", ""),
            severity=severity,
            category=category,
            threat_actors=actors,
            iocs=all_iocs,
            attck_techniques=all_techniques,
            cve_ids=llm_result.get("cve_ids", []),
            affected_products=llm_result.get("affected_products", []),
            recommendations=llm_result.get("recommendations", []),
            detection_rules=llm_result.get("detection_rules", []),
        )
        try:
            report.yara_rule  = generate_yara_rule(report)
            report.sigma_rules = generate_sigma_rules(report)
        except Exception:
            pass

        return report
