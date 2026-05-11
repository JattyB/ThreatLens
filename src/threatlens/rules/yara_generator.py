"""Generate YARA rules from ThreatReport IOCs and ATT&CK techniques."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from threatlens.models import IOCType, ThreatReport


def _safe_name(text: str) -> str:
    """Convert arbitrary text to a valid YARA identifier segment."""
    return re.sub(r"[^A-Za-z0-9_]", "_", text)


def generate_yara(report: ThreatReport) -> str:
    """Return a YARA rules string derived from the report's IOCs."""
    lines: list[str] = []
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    _write_header(lines, report, ts)

    # --- Hash rule (one rule per hash type group) ---
    hashes_by_type: dict[str, list[str]] = {
        IOCType.MD5: [],
        IOCType.SHA1: [],
        IOCType.SHA256: [],
    }
    for ioc in report.iocs:
        if ioc.ioc_type in hashes_by_type:
            hashes_by_type[ioc.ioc_type].append(ioc.value.lower())

    for ioc_type, hash_list in hashes_by_type.items():
        if not hash_list:
            continue
        rule_name = f"TL_{_safe_name(report.id)}_{ioc_type.value.upper()}_Hashes"
        lines.append(f"rule {rule_name}")
        lines.append("{")
        lines.append("    meta:")
        lines.append(f'        description = "Hash indicators from ThreatLens report {report.id}"')
        lines.append(f'        severity    = "{report.severity.value}"')
        lines.append(f'        category    = "{report.category.value}"')
        lines.append(f'        date        = "{ts}"')
        lines.append(f'        hash_type   = "{ioc_type.value}"')
        lines.append("    strings:")
        for i, h in enumerate(hash_list, 1):
            lines.append(f'        $h{i} = "{h}" nocase')
        lines.append("    condition:")
        lines.append("        any of them")
        lines.append("}")
        lines.append("")

    # --- File path rule ---
    file_paths = [ioc.value for ioc in report.iocs if ioc.ioc_type == IOCType.FILE_PATH]
    if file_paths:
        rule_name = f"TL_{_safe_name(report.id)}_FilePaths"
        lines.append(f"rule {rule_name}")
        lines.append("{")
        lines.append("    meta:")
        lines.append(f'        description = "File path indicators from ThreatLens report {report.id}"')
        lines.append(f'        severity    = "{report.severity.value}"')
        lines.append(f'        date        = "{ts}"')
        lines.append("    strings:")
        for i, fp in enumerate(file_paths[:20], 1):
            safe_fp = fp.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'        $fp{i} = "{safe_fp}" nocase wide ascii')
        lines.append("    condition:")
        lines.append("        any of them")
        lines.append("}")
        lines.append("")

    # --- Registry key rule ---
    reg_keys = [ioc.value for ioc in report.iocs if ioc.ioc_type == IOCType.REGISTRY_KEY]
    if reg_keys:
        rule_name = f"TL_{_safe_name(report.id)}_RegistryKeys"
        lines.append(f"rule {rule_name}")
        lines.append("{")
        lines.append("    meta:")
        lines.append(f'        description = "Registry key indicators from ThreatLens report {report.id}"')
        lines.append(f'        severity    = "{report.severity.value}"')
        lines.append(f'        date        = "{ts}"')
        lines.append("    strings:")
        for i, key in enumerate(reg_keys[:20], 1):
            safe_key = key.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'        $rk{i} = "{safe_key}" nocase wide ascii')
        lines.append("    condition:")
        lines.append("        any of them")
        lines.append("}")
        lines.append("")

    # --- Network IOC rule (domains / IPs) ---
    net_iocs: list[str] = []
    for ioc in report.iocs:
        if ioc.ioc_type in (IOCType.DOMAIN, IOCType.IPV4, IOCType.IPV6):
            net_iocs.append(ioc.value.lower())

    if net_iocs:
        rule_name = f"TL_{_safe_name(report.id)}_NetworkIndicators"
        lines.append(f"rule {rule_name}")
        lines.append("{")
        lines.append("    meta:")
        lines.append(f'        description = "Network indicators from ThreatLens report {report.id}"')
        lines.append(f'        severity    = "{report.severity.value}"')
        lines.append(f'        date        = "{ts}"')
        lines.append("    strings:")
        for i, net in enumerate(net_iocs[:30], 1):
            lines.append(f'        $net{i} = "{net}" nocase ascii wide')
        lines.append("    condition:")
        lines.append("        any of them")
        lines.append("}")
        lines.append("")

    # --- Mutex rule ---
    mutexes = [ioc.value for ioc in report.iocs if ioc.ioc_type == IOCType.MUTEX]
    if mutexes:
        rule_name = f"TL_{_safe_name(report.id)}_Mutexes"
        lines.append(f"rule {rule_name}")
        lines.append("{")
        lines.append("    meta:")
        lines.append(f'        description = "Mutex indicators from ThreatLens report {report.id}"')
        lines.append(f'        severity    = "{report.severity.value}"')
        lines.append(f'        date        = "{ts}"')
        lines.append("    strings:")
        for i, m in enumerate(mutexes[:20], 1):
            lines.append(f'        $mx{i} = "{m}" nocase wide ascii')
        lines.append("    condition:")
        lines.append("        any of them")
        lines.append("}")
        lines.append("")

    if len(lines) <= _header_line_count():
        lines.append("// No IOC-based YARA rules could be generated for this report.")
        lines.append("// Ensure the report contains hashes, file paths, registry keys, domains, or IPs.")

    return "\n".join(lines)


def generate_yara_rule(report: ThreatReport) -> str:
    """Return a single consolidated YARA rule (with hash module) for the report."""
    from datetime import datetime, timezone

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    # Build sanitized rule name
    raw_name = re.sub(r"[^A-Za-z0-9 _]", " ", report.title)
    words = [w for w in raw_name.split() if w]
    name_parts = "_".join(words[:6])
    if not name_parts or not name_parts[0].isalpha():
        name_parts = "TL_" + name_parts
    rule_name = re.sub(r"[^A-Za-z0-9_]", "_", name_parts)

    # Categorise IOCs
    md5s = [i.value.lower() for i in report.iocs if i.ioc_type == IOCType.MD5]
    sha1s = [i.value.lower() for i in report.iocs if i.ioc_type == IOCType.SHA1]
    sha256s = [i.value.lower() for i in report.iocs if i.ioc_type == IOCType.SHA256]
    ips = [i.value for i in report.iocs if i.ioc_type in (IOCType.IPV4, IOCType.IPV6)]
    domains = [i.value.lower() for i in report.iocs if i.ioc_type == IOCType.DOMAIN]
    urls = [i.value for i in report.iocs if i.ioc_type == IOCType.URL]
    emails = [i.value.lower() for i in report.iocs if i.ioc_type == IOCType.EMAIL]
    paths = [i.value for i in report.iocs if i.ioc_type == IOCType.FILE_PATH]
    reg_keys = [i.value for i in report.iocs if i.ioc_type == IOCType.REGISTRY_KEY]

    has_hashes = bool(md5s or sha1s or sha256s)
    has_strings = bool(ips or domains or urls or emails or paths or reg_keys)

    lines: list[str] = []
    if has_hashes:
        lines.append('import "hash"')
        lines.append("")

    description = report.summary[:120] if report.summary else f"Detects IOCs from report {report.id}"
    description = description.replace('"', "'")

    lines.append(f"rule {rule_name}")
    lines.append("{")
    lines.append("    meta:")
    lines.append('        author      = "ThreatLens Auto-Generated"')
    lines.append(f'        date        = "{ts}"')
    lines.append(f'        description = "{description}"')
    lines.append(f'        reference   = "{report.source}"')
    lines.append(f'        severity    = "{report.severity.value}"')
    lines.append('        tlp         = "white"')
    lines.append(f'        report_id   = "{report.id}"')

    if has_strings:
        lines.append("    strings:")
        for idx, ip in enumerate(ips[:20]):
            lines.append(f'        $ip_{idx} = "{ip}" ascii wide')
        for idx, dom in enumerate(domains[:20]):
            lines.append(f'        $domain_{idx} = "{dom}" ascii wide nocase')
        for idx, url in enumerate(urls[:10]):
            safe = url.replace('"', '\\"')
            lines.append(f'        $url_{idx} = "{safe}"')
        for idx, em in enumerate(emails[:10]):
            lines.append(f'        $email_{idx} = "{em}" ascii wide')
        for idx, fp in enumerate(paths[:10]):
            safe = fp.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'        $path_{idx} = "{safe}" nocase wide ascii')
        for idx, rk in enumerate(reg_keys[:10]):
            safe = rk.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'        $reg_{idx} = "{safe}" nocase wide ascii')

    lines.append("    condition:")
    cond_parts: list[str] = []
    if sha256s:
        checks = " or\n            ".join(
            f'hash.sha256(0, filesize) == "{h}"' for h in sha256s[:5]
        )
        cond_parts.append(checks)
    if md5s:
        checks = " or\n            ".join(
            f'hash.md5(0, filesize) == "{h}"' for h in md5s[:5]
        )
        cond_parts.append(checks)
    if has_strings:
        cond_parts.append("any of ($ip_*, $domain_*, $url_*, $email_*, $path_*, $reg_*)")

    if cond_parts:
        lines.append("        " + " or\n        ".join(cond_parts))
    else:
        lines.append("        false // no IOCs available")
    lines.append("}")

    return "\n".join(lines)


def generate_yara_from_iocs(iocs, rule_name: str) -> str:
    """Generate a single YARA rule from an arbitrary list of IOC objects."""
    from datetime import datetime, timezone
    from threatlens.models import IOC

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    safe_name = re.sub(r"[^A-Za-z0-9_]", "_", rule_name)
    if safe_name and not safe_name[0].isalpha():
        safe_name = "TL_" + safe_name

    md5s = [i.value.lower() for i in iocs if i.ioc_type == IOCType.MD5]
    sha256s = [i.value.lower() for i in iocs if i.ioc_type == IOCType.SHA256]
    ips = [i.value for i in iocs if i.ioc_type in (IOCType.IPV4, IOCType.IPV6)]
    domains = [i.value.lower() for i in iocs if i.ioc_type == IOCType.DOMAIN]
    others = [i.value for i in iocs
              if i.ioc_type not in (IOCType.MD5, IOCType.SHA1, IOCType.SHA256,
                                    IOCType.IPV4, IOCType.IPV6, IOCType.DOMAIN)]

    has_hashes = bool(md5s or sha256s)
    lines: list[str] = []
    if has_hashes:
        lines.append('import "hash"')
        lines.append("")

    lines.append(f"rule {safe_name}")
    lines.append("{")
    lines.append("    meta:")
    lines.append('        author = "ThreatLens Auto-Generated"')
    lines.append(f'        date   = "{ts}"')
    lines.append(f'        name   = "{rule_name}"')

    has_strings = bool(ips or domains or others)
    if has_strings:
        lines.append("    strings:")
        for idx, ip in enumerate(ips[:20]):
            lines.append(f'        $ip_{idx} = "{ip}" ascii wide')
        for idx, dom in enumerate(domains[:20]):
            lines.append(f'        $dom_{idx} = "{dom}" ascii wide nocase')
        for idx, val in enumerate(others[:20]):
            safe = val.replace("\\", "\\\\").replace('"', '\\"')
            lines.append(f'        $ioc_{idx} = "{safe}" nocase')

    lines.append("    condition:")
    cond_parts: list[str] = []
    if sha256s:
        cond_parts.append(" or ".join(f'hash.sha256(0, filesize) == "{h}"' for h in sha256s[:5]))
    if md5s:
        cond_parts.append(" or ".join(f'hash.md5(0, filesize) == "{h}"' for h in md5s[:5]))
    if has_strings:
        cond_parts.append("any of them")

    lines.append("        " + (" or ".join(cond_parts) if cond_parts else "false"))
    lines.append("}")
    return "\n".join(lines)


def validate_yara_syntax(rule: str) -> tuple[bool, str]:
    """Structural YARA syntax validator (no YARA binary required).

    Checks: balanced braces, required sections (meta/strings/condition),
    valid rule identifiers.
    """
    errors: list[str] = []

    # Check balanced braces
    depth = 0
    for ch in rule:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        if depth < 0:
            errors.append("Unmatched closing brace '}'")
            break
    if depth != 0:
        errors.append(f"Unbalanced braces (net depth={depth})")

    # Find rule blocks
    rule_pattern = re.compile(r'\brule\s+([A-Za-z_][A-Za-z0-9_]*)')
    rule_matches = list(rule_pattern.finditer(rule))

    if not rule_matches:
        errors.append("No valid 'rule <Identifier>' declarations found")
    else:
        for m in rule_matches:
            name = m.group(1)
            if not re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', name):
                errors.append(f"Invalid rule identifier: '{name}'")

    # Check required sections appear somewhere in the rule text
    for section in ("meta:", "condition:"):
        if section not in rule:
            errors.append(f"Missing required section: '{section}'")

    if errors:
        return False, "; ".join(errors)
    return True, "OK"


def _header_line_count() -> int:
    return 5  # rough count of comment-only header lines


def _write_header(lines: list[str], report: ThreatReport, ts: str) -> None:
    lines.append(f"// ThreatLens YARA Rules — Report {report.id}")
    lines.append(f"// Generated: {ts}")
    lines.append(f"// Source: {report.source}  |  Severity: {report.severity.value.upper()}")
    lines.append(f"// Title: {report.title}")
    lines.append("")
