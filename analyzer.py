"""LLM-powered threat intelligence analyzer.

This is the brain of ThreatLens. It takes raw threat intelligence text,
combines it with IOCs and ATT&CK mappings from the deterministic modules,
and uses Claude to produce a comprehensive threat analysis.

Architecture note:
  The analyzer follows a "hybrid intelligence" pattern:
    1. Regex extracts IOCs (fast, deterministic, zero cost)
    2. Keyword matching maps to ATT&CK (fast, deterministic)
    3. LLM analyzes context, validates findings, adds insights (slow, expensive, smart)

  This means the LLM call is enriched with structured data, leading to better
  analysis than raw text alone. The LLM can also catch IOCs and techniques
  that the deterministic modules missed.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime

from threatlens.core.attck_mapper import map_to_attck
from threatlens.core.ioc_extractor import extract_iocs
from threatlens.models import (
    ATTCKTechnique,
    IOC,
    IOCType,
    Severity,
    ThreatActor,
    ThreatCategory,
    ThreatReport,
)

# ---------------------------------------------------------------------------
# System prompt for threat analysis
# ---------------------------------------------------------------------------

ANALYSIS_SYSTEM_PROMPT = """You are ThreatLens, an expert threat intelligence analyst.
You analyze raw threat intelligence text and produce structured assessments.

You will receive:
1. Raw threat intelligence text
2. IOCs already extracted by regex (for validation)
3. MITRE ATT&CK techniques already mapped by keywords (for validation)

Your job is to:
1. Provide an executive summary (2-3 sentences)
2. Classify the threat severity: critical, high, medium, low, or info
3. Classify the threat category: malware, ransomware, phishing, apt, exploit,
   botnet, data_breach, ddos, supply_chain, insider_threat, or unknown
4. Identify threat actors (if mentioned)
5. Validate and supplement the IOC extractions — are there IOCs the regex missed?
6. Validate and supplement ATT&CK mappings — are there techniques the keywords missed?
7. List affected products/software
8. Provide actionable recommendations (3-5 items)
9. Suggest detection rules or signatures (YARA-like pseudocode or Sigma-like descriptions)

Respond ONLY with valid JSON matching this exact schema:
{
  "summary": "string",
  "severity": "critical|high|medium|low|info",
  "category": "malware|ransomware|phishing|apt|exploit|botnet|data_breach|ddos|supply_chain|insider_threat|unknown",
  "threat_actors": [{"name": "string", "aliases": ["string"], "motivation": "string", "country": "string"}],
  "additional_iocs": [{"value": "string", "ioc_type": "ipv4|ipv6|domain|url|email|md5|sha1|sha256|cve|file_path|registry_key|mutex", "context": "string"}],
  "additional_techniques": [{"technique_id": "string", "name": "string", "tactic": "string", "relevance": "string"}],
  "cve_ids": ["string"],
  "affected_products": ["string"],
  "recommendations": ["string"],
  "detection_rules": ["string"]
}

Be precise. Do not hallucinate IOCs or CVE IDs — only report what the text supports.
If information is not present in the source text, use empty arrays/strings."""


def _build_analysis_prompt(
    text: str,
    iocs: list[IOC],
    techniques: list[ATTCKTechnique],
) -> str:
    """Build the user prompt with extracted data for LLM analysis."""
    ioc_summary = "\n".join(
        f"  - [{ioc.ioc_type.value}] {ioc.value}" for ioc in iocs[:50]
    ) or "  (none extracted)"

    tech_summary = "\n".join(
        f"  - {t.technique_id} {t.name} ({t.tactic})" for t in techniques[:15]
    ) or "  (none mapped)"

    return f"""Analyze the following threat intelligence text.

## RAW THREAT INTELLIGENCE
{text}

## PRE-EXTRACTED IOCs (by regex — validate these)
{ioc_summary}

## PRE-MAPPED ATT&CK TECHNIQUES (by keywords — validate these)
{tech_summary}

Provide your complete analysis as JSON."""


class ThreatAnalyzer:
    """Orchestrates the full threat analysis pipeline.

    Usage:
        analyzer = ThreatAnalyzer()  # reads ANTHROPIC_API_KEY from env
        report = await analyzer.analyze("Raw threat intel text here...")
    """

    def __init__(self, api_key: str | None = None, model: str = "claude-sonnet-4-20250514"):
        """Initialize with Claude API credentials.

        Args:
            api_key: Anthropic API key. Falls back to ANTHROPIC_API_KEY env var.
            model: Claude model to use. Sonnet is the best balance of
                   quality/speed/cost for structured analysis tasks.
        """
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.model = model
        self._client: anthropic.Anthropic | None = None

    @property
    def client(self):
        """Lazy-initialize the Anthropic client."""
        if self._client is None:
            if not self.api_key:
                raise ValueError(
                    "No API key found. Set ANTHROPIC_API_KEY environment variable "
                    "or pass api_key to ThreatAnalyzer()."
                )
            import anthropic
            self._client = anthropic.Anthropic(api_key=self.api_key)
        return self._client

    def analyze(
        self,
        text: str,
        source: str = "manual",
    ) -> ThreatReport:
        """Run the complete analysis pipeline on threat intelligence text.

        Pipeline:
          1. Extract IOCs via regex
          2. Map to ATT&CK via keywords
          3. Send enriched prompt to Claude for deep analysis
          4. Merge all results into a ThreatReport

        Args:
            text: Raw threat intelligence text.
            source: Label for where this text came from.

        Returns:
            A fully populated ThreatReport object.
        """
        # Step 1: Deterministic IOC extraction
        iocs = extract_iocs(text)

        # Step 2: Deterministic ATT&CK mapping
        techniques = map_to_attck(text)

        # Step 3: LLM analysis
        llm_result = self._call_llm(text, iocs, techniques)

        # Step 4: Merge everything into a report
        report = self._build_report(
            text=text,
            source=source,
            iocs=iocs,
            techniques=techniques,
            llm_result=llm_result,
        )

        return report

    def analyze_without_llm(self, text: str, source: str = "manual") -> ThreatReport:
        """Run analysis using only deterministic modules (no API call).

        Useful for testing, offline use, or when you want to save API costs.
        """
        iocs = extract_iocs(text)
        techniques = map_to_attck(text)

        return ThreatReport(
            id=str(uuid.uuid4())[:8],
            title=f"Analysis of {source}",
            source=source,
            raw_text=text,
            timestamp=datetime.utcnow(),
            severity=Severity.INFO,
            category=ThreatCategory.UNKNOWN,
            iocs=iocs,
            attck_techniques=techniques,
            cve_ids=[ioc.value for ioc in iocs if ioc.ioc_type == IOCType.CVE],
            summary="Analysis performed without LLM. IOCs and ATT&CK mappings are deterministic only.",
            recommendations=["Enable LLM analysis for full threat assessment."],
        )

    def _call_llm(
        self,
        text: str,
        iocs: list[IOC],
        techniques: list[ATTCKTechnique],
    ) -> dict:
        """Send enriched prompt to Claude and parse JSON response."""
        prompt = _build_analysis_prompt(text, iocs, techniques)

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=4096,
                system=ANALYSIS_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": prompt}],
            )

            # Extract text content from response
            raw_text = ""
            for block in response.content:
                if block.type == "text":
                    raw_text += block.text

            # Parse JSON — handle potential markdown code fences
            cleaned = raw_text.strip()
            if cleaned.startswith("```"):
                cleaned = cleaned.split("\n", 1)[1]  # remove first line
                cleaned = cleaned.rsplit("```", 1)[0]  # remove last fence

            return json.loads(cleaned)

        except Exception as e:
            if "APIError" in type(e).__name__ or "anthropic" in type(e).__module__:
                return {"error": f"Claude API error: {e}", "summary": "LLM analysis failed."}
            raise
        except json.JSONDecodeError:
            return {"error": "Failed to parse LLM response as JSON", "summary": raw_text[:500]}

    def _build_report(
        self,
        text: str,
        source: str,
        iocs: list[IOC],
        techniques: list[ATTCKTechnique],
        llm_result: dict,
    ) -> ThreatReport:
        """Merge deterministic extractions with LLM analysis into a ThreatReport."""
        # Merge additional IOCs from LLM
        all_iocs = list(iocs)
        seen_values = {ioc.value.lower() for ioc in iocs}
        for raw_ioc in llm_result.get("additional_iocs", []):
            if raw_ioc.get("value", "").lower() not in seen_values:
                try:
                    all_iocs.append(IOC(
                        value=raw_ioc["value"],
                        ioc_type=IOCType(raw_ioc["ioc_type"]),
                        context=raw_ioc.get("context", "Identified by LLM"),
                        confidence=0.7,  # LLM-found IOCs get lower confidence
                    ))
                    seen_values.add(raw_ioc["value"].lower())
                except (ValueError, KeyError):
                    continue

        # Merge additional ATT&CK techniques from LLM
        all_techniques = list(techniques)
        seen_ids = {t.technique_id for t in techniques}
        for raw_tech in llm_result.get("additional_techniques", []):
            if raw_tech.get("technique_id", "") not in seen_ids:
                try:
                    all_techniques.append(ATTCKTechnique(
                        technique_id=raw_tech["technique_id"],
                        name=raw_tech["name"],
                        tactic=raw_tech["tactic"],
                        relevance=raw_tech.get("relevance", "Identified by LLM"),
                    ))
                    seen_ids.add(raw_tech["technique_id"])
                except (ValueError, KeyError):
                    continue

        # Parse threat actors
        actors = []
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

        # Parse severity and category with fallbacks
        try:
            severity = Severity(llm_result.get("severity", "info"))
        except ValueError:
            severity = Severity.INFO

        try:
            category = ThreatCategory(llm_result.get("category", "unknown"))
        except ValueError:
            category = ThreatCategory.UNKNOWN

        return ThreatReport(
            id=str(uuid.uuid4())[:8],
            title=f"Threat Analysis: {source}",
            source=source,
            raw_text=text,
            timestamp=datetime.utcnow(),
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
