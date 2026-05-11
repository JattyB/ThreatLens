"""LLM-powered threat intelligence analyzer."""

from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime, timezone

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

_COUNTRY_HINTS: dict[str, str] = {
    "russian": "Russia",
    "russia": "Russia",
    "svr": "Russia",
    "fsb": "Russia",
    "apt28": "Russia",
    "apt29": "Russia",
    "cozy bear": "Russia",
    "fancy bear": "Russia",
    "midnight blizzard": "Russia",
    "nobelium": "Russia",
    "chinese": "China",
    "china": "China",
    "pla": "China",
    "apt41": "China",
    "apt40": "China",
    "north korean": "North Korea",
    "north korea": "North Korea",
    "dprk": "North Korea",
    "lazarus": "North Korea",
    "iranian": "Iran",
    "iran": "Iran",
    "mois": "Iran",
    "phosphorus": "Iran",
}

_MOTIVATION_HINTS: dict[str, str] = {
    "espionage": "espionage",
    "intelligence collection": "espionage",
    "nation-state": "espionage",
    "state-sponsored": "espionage",
    "financial": "financial gain",
    "ransomware": "financial gain",
    "extortion": "financial gain",
    "sabotage": "sabotage / disruption",
    "disruption": "sabotage / disruption",
    "hacktivism": "hacktivism",
}


def _extract_actors_deterministic(text: str) -> list[ThreatActor]:
    """Extract threat actors from text using regex heuristics.

    Handles the canonical advisory format:
        Actor: NAME (alias1 / alias2 / alias3)
    and also bare mentions like "Threat actor APT29".
    """
    actors: list[ThreatActor] = []
    seen_names: set[str] = set()
    text_lower = text.lower()

    # Pattern 1: "Actor: NAME (alias1 / alias2)" — handles version numbers and trailing labels
    p1 = re.compile(
        r'(?im)^(?:Threat\s+)?Actor[:\s]+([A-Z][A-Za-z0-9][A-Za-z0-9\s\-\.]*?)'
        r'(?:\s*\(([^)]+)\))?[\s\w]*$'
    )
    for m in p1.finditer(text):
        name = m.group(1).strip().rstrip(".,")
        if not name or name.lower() in seen_names:
            continue
        seen_names.add(name.lower())

        aliases_str = m.group(2) or ""
        aliases = [a.strip() for a in aliases_str.split("/") if a.strip()]

        country    = _detect_country(name, aliases, text_lower)
        motivation = _detect_motivation(text_lower)

        actors.append(ThreatActor(
            name=name,
            aliases=aliases,
            country=country,
            motivation=motivation,
        ))

    return actors


def _detect_country(name: str, aliases: list[str], text_lower: str) -> str:
    """Return likely country from actor name, aliases, and surrounding text."""
    candidates = [name.lower()] + [a.lower() for a in aliases]
    for hint, country in _COUNTRY_HINTS.items():
        for c in candidates:
            if re.search(r'\b' + re.escape(hint) + r'\b', c):
                return country
    for hint, country in _COUNTRY_HINTS.items():
        if re.search(r'\b' + re.escape(hint) + r'\b', text_lower):
            return country
    return ""


def _detect_motivation(text_lower: str) -> str:
    for hint, motivation in _MOTIVATION_HINTS.items():
        if hint in text_lower:
            return motivation
    return ""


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
    """Orchestrates the full threat analysis pipeline."""

    def __init__(self, api_key: str | None = None, model: str = "claude-sonnet-4-20250514"):
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.model = model
        self._client: anthropic.Anthropic | None = None

    @property
    def client(self):
        if self._client is None:
            if not self.api_key:
                raise ValueError(
                    "No API key found. Set ANTHROPIC_API_KEY environment variable "
                    "or pass api_key to ThreatAnalyzer()."
                )
            import anthropic
            self._client = anthropic.Anthropic(api_key=self.api_key)
        return self._client

    def analyze(self, text: str, source: str = "manual") -> ThreatReport:
        """Run the complete analysis pipeline, auto-detecting query vs. report."""
        from threatlens.core.query_detector import classify_input

        if classify_input(text) == "query":
            from threatlens.core.query_handler import QueryHandler
            handler = QueryHandler(api_key=self.api_key, model=self.model)
            return handler.handle_query(query=text, source=source)

        return self._analyze_report(text=text, source=source)

    def _analyze_report(self, text: str, source: str) -> ThreatReport:
        """Run the IOC-extraction + LLM pipeline for actual threat reports."""
        iocs = extract_iocs(text)
        techniques = map_to_attck(text)
        llm_result = self._call_llm(text, iocs, techniques)
        return self._build_report(
            text=text,
            source=source,
            iocs=iocs,
            techniques=techniques,
            llm_result=llm_result,
        )

    def analyze_without_llm(self, text: str, source: str = "manual") -> ThreatReport:
        """Run analysis using only deterministic modules (no API call)."""
        from threatlens.rules import generate_yara_rule, generate_sigma_rules

        iocs       = extract_iocs(text)
        techniques = map_to_attck(text)
        actors     = _extract_actors_deterministic(text)

        report = ThreatReport(
            id=str(uuid.uuid4())[:8],
            title=f"Analysis of {source}",
            source=source,
            raw_text=text,
            timestamp=datetime.now(timezone.utc),
            severity=Severity.INFO,
            category=ThreatCategory.UNKNOWN,
            iocs=iocs,
            attck_techniques=techniques,
            threat_actors=actors,
            cve_ids=[ioc.value for ioc in iocs if ioc.ioc_type == IOCType.CVE],
            summary="Analysis performed without LLM. IOCs and ATT&CK mappings are deterministic only.",
            recommendations=["Enable LLM analysis for full threat assessment."],
        )
        report.yara_rule = generate_yara_rule(report)
        report.sigma_rules = generate_sigma_rules(report)
        return report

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

            raw_text = ""
            for block in response.content:
                if block.type == "text":
                    raw_text += block.text

            cleaned = raw_text.strip()
            if cleaned.startswith("```"):
                cleaned = cleaned.split("\n", 1)[1]
                cleaned = cleaned.rsplit("```", 1)[0]

            try:
                return json.loads(cleaned)
            except json.JSONDecodeError:
                return {"error": "Failed to parse LLM response as JSON", "summary": raw_text[:500]}

        except Exception as e:
            if "APIError" in type(e).__name__ or "anthropic" in type(e).__module__:
                return {"error": f"Claude API error: {e}", "summary": "LLM analysis failed."}
            raise

    def _build_report(
        self,
        text: str,
        source: str,
        iocs: list[IOC],
        techniques: list[ATTCKTechnique],
        llm_result: dict,
    ) -> ThreatReport:
        """Merge deterministic extractions with LLM analysis into a ThreatReport."""
        all_iocs = list(iocs)
        seen_values = {ioc.value.lower() for ioc in iocs}
        for raw_ioc in llm_result.get("additional_iocs", []):
            if raw_ioc.get("value", "").lower() not in seen_values:
                try:
                    all_iocs.append(IOC(
                        value=raw_ioc["value"],
                        ioc_type=IOCType(raw_ioc["ioc_type"]),
                        context=raw_ioc.get("context", "Identified by LLM"),
                        confidence=0.7,
                    ))
                    seen_values.add(raw_ioc["value"].lower())
                except (ValueError, KeyError):
                    continue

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
            title=f"Threat Analysis: {source}",
            source=source,
            raw_text=text,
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
        report.yara_rule = generate_yara_rule(report)
        report.sigma_rules = generate_sigma_rules(report)
        return report
