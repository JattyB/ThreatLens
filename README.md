<div align="center">

# ThreatLens

**AI-Powered Threat Intelligence Analyzer**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776ab?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![Claude API](https://img.shields.io/badge/Claude_API-Anthropic-d4a574?style=flat-square)](https://anthropic.com)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-e34f26?style=flat-square)](https://attack.mitre.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen?style=flat-square)]()

Analyze threat intelligence, extract IOCs, map to MITRE ATT&CK, generate detection rules — powered by AI and real-time web search.

</div>

---

## What is ThreatLens?

ThreatLens is a hybrid regex + LLM pipeline for analyzing threat reports and advisories. Paste any threat advisory and it extracts 12 IOC types (IPs, domains, URLs, hashes, CVEs, registry keys, file paths, mutexes, and more), maps behaviors to 60+ MITRE ATT&CK techniques via keyword matching, then enriches the result with Claude AI for an executive summary, severity rating, and actionable recommendations.

For natural language queries — "ransomware actors targeting healthcare" or "recent LockBit campaigns" — ThreatLens searches the web for current intelligence using DuckDuckGo and generates a structured briefing. Both modes persist results in a local SQLite database, enabling cross-report IOC correlation and threat actor profile tracking across sessions.

Detection engineering is built in: every analysis auto-generates YARA and Sigma rules ready to deploy. Reports export to Markdown, JSON, PDF, and DOCX. A FastAPI + htmx web dashboard provides a browser-based interface for analysis, feed monitoring, history browsing, actor profiles, and IOC search.

---

## Quick Start

**Prerequisites:** Python 3.11+, an [Anthropic API key](https://console.anthropic.com)

```bash
git clone https://github.com/JattyB/ThreatLens.git
cd ThreatLens
python -m venv .venv
source .venv/bin/activate        # Linux/Mac
# .venv\Scripts\Activate         # Windows
pip install -e ".[dev]"
cp .env.example .env             # add your ANTHROPIC_API_KEY
threatlens analyze -f samples/apt29_advisory.txt
```

---

## Two Modes of Analysis

### Mode 1: Paste a threat report

When you provide a full advisory or report, ThreatLens extracts IOCs via regex, maps behaviors to ATT&CK via keyword matching, and enriches with Claude AI analysis.

```bash
# Analyze a local advisory file
threatlens analyze -f samples/apt29_advisory.txt

# Analyze inline text, skip LLM (no API key needed)
threatlens analyze -t "192.168.1.1 dropped ransomware.exe" --no-llm

# Analyze and export PDF + DOCX
threatlens analyze -f advisory.txt --format pdf --format docx
```

### Mode 2: Ask a question

When you type a natural language query, ThreatLens searches the web for current intelligence, then generates a structured briefing.

```bash
# Query current threat landscape
threatlens analyze -t "ransomware actors targeting healthcare 2025"

# Ask about a specific actor
threatlens analyze -t "LockBit tactics and known IOCs"

# Ask about recent campaigns
threatlens analyze -t "attacks on telecom industry this year"
```

---

## Live Threat Feeds

| Feed | Source | Auth | Description |
|------|--------|------|-------------|
| `nvd` | NIST NVD | None | Recent CVEs with CVSS scores |
| `cisa_kev` | CISA | None | Known Exploited Vulnerabilities catalog |
| `github_advisory` | GitHub | None | Security advisories from GitHub |
| `hackernews` | The Hacker News | None | Latest cybersecurity news |
| `bleepingcomputer` | BleepingComputer | None | Malware and breach coverage |
| `otx` | AlienVault OTX | Optional (`OTX_API_KEY`) | Threat intelligence pulses |
| `pulsedive` | Pulsedive | Optional (`PULSEDIVE_API_KEY`) | Enriched threat indicators |

```bash
# Fetch and analyze the CISA KEV feed
threatlens feed cisa_kev

# Fetch NVD CVEs from the last 14 days
threatlens feed nvd --days 14 --limit 20

# Fetch without running LLM analysis
threatlens feed hackernews --no-analyze
```

---

## Features

### Threat Correlation
IOCs are tracked across every report in the local SQLite database. When a new analysis shares indicators with past reports, ThreatLens flags the overlap and links the related reports. Run `threatlens correlate <report-id>` to explore connections.

### Detection Rules
YARA and Sigma rules are auto-generated for every analysis — scoped to the extracted IOCs and mapped ATT&CK techniques. Export them as `.yar` and `.yml` files ready for your SIEM or endpoint tooling.

### Report Export
Every report can be exported to Markdown, JSON, PDF (with charts), or DOCX. Use `--format all` during analysis or export any saved report later with `threatlens export <id>`.

### Threat Actor Tracking
Actors mentioned in reports are extracted and stored in persistent profiles. Profiles accumulate aliases, attributed techniques, associated IOCs, and linked reports across sessions. Merge duplicate profiles with `threatlens merge-actors`.

### Web Dashboard
Launch `threatlens dashboard` for a browser UI at `http://127.0.0.1:8000`. Tabs: Analyze, Feeds, History, Actors, IOC Search, Correlation.

---

## CLI Reference

| Command | Description | Example |
|---------|-------------|---------|
| `analyze` | Analyze text or ask a question | `threatlens analyze -f advisory.txt` |
| `iocs` | Extract IOCs without LLM | `threatlens iocs -t "1.2.3.4 evil.com"` |
| `feed` | Fetch a live threat feed | `threatlens feed nvd --days 7` |
| `history` | List past reports | `threatlens history --limit 10` |
| `report` | Show a saved report | `threatlens report <id>` |
| `search` | Search IOCs across reports | `threatlens search evil.com` |
| `correlate` | Show correlated reports | `threatlens correlate <id>` |
| `stats` | Aggregate statistics | `threatlens stats` |
| `rules` | Show YARA/Sigma rules | `threatlens rules <id>` |
| `export` | Export report to file | `threatlens export <id> --format pdf` |
| `export-rules` | Export .yar and .yml files | `threatlens export-rules <id>` |
| `generate-rules` | Generate rules from text | `threatlens generate-rules -f advisory.txt` |
| `actors` | List threat actors | `threatlens actors --sort-by last_seen` |
| `actor` | Show actor profile | `threatlens actor "APT29" --techniques` |
| `merge-actors` | Merge duplicate actors | `threatlens merge-actors "APT29" "Cozy Bear"` |
| `dashboard` | Launch web dashboard | `threatlens dashboard --port 8000` |
| `db` | Manage database | `threatlens db --reset` |

---

## Architecture

```
src/threatlens/
├── cli.py                  # Click CLI entry point
├── core/
│   ├── analyzer.py         # Main pipeline (LLM + deterministic)
│   ├── ioc_extractor.py    # Regex IOC extraction (12 types)
│   ├── attck_mapper.py     # MITRE ATT&CK keyword mapping
│   ├── query_detector.py   # Detects natural language queries
│   └── query_handler.py    # Web search + LLM briefing
├── db/
│   ├── database.py         # SQLite persistence layer
│   ├── correlator.py       # Cross-report IOC correlation
│   └── actor_tracker.py    # Threat actor profile management
├── feeds/
│   ├── cve.py              # NVD feed
│   ├── cisa.py             # CISA KEV feed
│   ├── github_advisories.py
│   ├── news.py             # The Hacker News + BleepingComputer
│   ├── otx.py              # AlienVault OTX
│   └── pulsedive.py        # Pulsedive
├── rules/
│   ├── yara_generator.py
│   └── sigma_generator.py
├── output/
│   ├── reporter.py         # Markdown + JSON output
│   ├── pdf_exporter.py     # PDF with charts
│   ├── docx_exporter.py    # Word document export
│   └── chart_builder.py    # matplotlib charts
├── dashboard/
│   └── app.py              # FastAPI + htmx web UI
└── models/
    └── schemas.py          # Pydantic data models
```

**Pipeline:**
```
Text Input  →  IOC Extraction  →  ATT&CK Mapping  →  LLM Analysis  →  Report
NL Query    →  Web Search      →  LLM Briefing    →  Report
```

---

## Tech Stack

| Component | Technology |
|-----------|-----------|
| Language | Python 3.11+ |
| AI | Claude API (Anthropic) |
| Web framework | FastAPI + htmx |
| CLI | Click + Rich |
| Data models | Pydantic v2 |
| Database | SQLite |
| Web search | duckduckgo-search (ddgs) |
| HTTP client | httpx |
| Charts | matplotlib |
| PDF export | reportlab |
| DOCX export | python-docx |

---

## Testing

```bash
pytest tests/ -v
```

60+ tests covering unit, integration, and edge cases — including parameterized tests, fixtures, boundary testing, malformed input handling, and defanged IOC parsing.

```
tests/
├── unit/           # ioc_extractor, attck_mapper, schemas, rules, reporter
├── integration/    # database, analyzer pipeline, feeds, correlator, actor_tracker
└── edge_cases/     # malformed input, defanged IOCs, hash disambiguation
```

---

## License

MIT — Jatin Bhardwaj
