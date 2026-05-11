"""Generate Sigma rules from ThreatReport ATT&CK techniques."""

from __future__ import annotations

import textwrap
from datetime import datetime, timezone

from threatlens.models import ThreatReport

# Maps ATT&CK technique ID prefix → Sigma rule template factory.
# Each value is a callable(technique_id, technique_name, report) -> str.

_SIGMA_TEMPLATES: dict[str, str] = {
    # Execution
    "T1059.001": """\
        title: Suspicious PowerShell Execution - {technique_name} ({report_id})
        status: experimental
        description: Detects PowerShell execution patterns associated with {technique_name}
        references:
            - https://attack.mitre.org/techniques/{technique_id_url}/
        tags:
            - attack.execution
            - attack.{technique_id_lower}
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image|endswith: '\\powershell.exe'
                CommandLine|contains|any:
                    - '-EncodedCommand'
                    - '-enc '
                    - 'IEX('
                    - 'Invoke-Expression'
                    - 'bypass'
                    - '-nop'
                    - '-windowstyle hidden'
            condition: selection
        falsepositives:
            - Legitimate administrative scripts
        level: {level}
    """,
    "T1059.003": """\
        title: Suspicious CMD Execution - {technique_name} ({report_id})
        status: experimental
        description: Detects cmd.exe execution patterns associated with {technique_name}
        tags:
            - attack.execution
            - attack.{technique_id_lower}
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image|endswith: '\\cmd.exe'
                CommandLine|contains|any:
                    - '/c echo'
                    - '2>&1'
                    - 'certutil'
                    - 'bitsadmin'
            condition: selection
        falsepositives:
            - Administrative batch scripts
        level: {level}
    """,
    "T1059.005": """\
        title: Malicious VBA / VBScript - {technique_name} ({report_id})
        status: experimental
        description: Detects VBScript execution consistent with {technique_name}
        tags:
            - attack.execution
            - attack.{technique_id_lower}
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image|endswith|any:
                    - '\\wscript.exe'
                    - '\\cscript.exe'
                CommandLine|contains|any:
                    - '.vbs'
                    - '.vbe'
                    - 'auto_open'
            condition: selection
        falsepositives:
            - Legitimate VBScript automation
        level: {level}
    """,
    "T1053": """\
        title: Scheduled Task Creation - {technique_name} ({report_id})
        status: experimental
        description: Detects scheduled task creation via schtasks or at.exe
        tags:
            - attack.execution
            - attack.persistence
            - attack.{technique_id_lower}
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                Image|endswith|any:
                    - '\\schtasks.exe'
                    - '\\at.exe'
                CommandLine|contains: '/create'
            condition: selection
        falsepositives:
            - Legitimate software installation
        level: {level}
    """,
    # Persistence
    "T1547.001": """\
        title: Registry Run Key Persistence - {technique_name} ({report_id})
        status: experimental
        description: Detects modification of Run/RunOnce registry keys for persistence
        tags:
            - attack.persistence
            - attack.{technique_id_lower}
        logsource:
            category: registry_set
            product: windows
        detection:
            selection:
                TargetObject|contains|any:
                    - '\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\'
                    - '\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\'
            condition: selection
        falsepositives:
            - Legitimate software adding autostart entries
        level: {level}
    """,
    "T1505.003": """\
        title: Web Shell Upload / Creation - {technique_name} ({report_id})
        status: experimental
        description: Detects web shell file creation on a web server
        tags:
            - attack.persistence
            - attack.{technique_id_lower}
        logsource:
            category: file_event
            product: windows
        detection:
            selection:
                TargetFilename|contains|any:
                    - '\\inetpub\\'
                    - '\\wwwroot\\'
                    - '\\htdocs\\'
                TargetFilename|endswith|any:
                    - '.asp'
                    - '.aspx'
                    - '.php'
                    - '.jsp'
            condition: selection
        falsepositives:
            - Legitimate web application deployment
        level: {level}
    """,
    # Privilege Escalation
    "T1068": """\
        title: Privilege Escalation Exploit - {technique_name} ({report_id})
        status: experimental
        description: Detects processes attempting local privilege escalation
        tags:
            - attack.privilege_escalation
            - attack.{technique_id_lower}
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                IntegrityLevel: 'High'
                ParentIntegrityLevel: 'Medium'
                Image|contains|any:
                    - 'exploit'
                    - 'privesc'
            condition: selection
        falsepositives:
            - UAC prompts for legitimate elevation
        level: {level}
    """,
    "T1548.002": """\
        title: UAC Bypass Attempt - {technique_name} ({report_id})
        status: experimental
        description: Detects common UAC bypass techniques
        tags:
            - attack.privilege_escalation
            - attack.{technique_id_lower}
        logsource:
            category: process_creation
            product: windows
        detection:
            selection_fodhelper:
                Image|endswith: '\\fodhelper.exe'
                ParentCommandLine|contains: 'cmd'
            selection_eventvwr:
                Image|endswith: '\\eventvwr.exe'
                CommandLine|contains: 'mscfile'
            condition: 1 of selection_*
        falsepositives:
            - Unlikely in production
        level: {level}
    """,
    # Defense Evasion
    "T1027": """\
        title: Obfuscated / Encoded Payload - {technique_name} ({report_id})
        status: experimental
        description: Detects use of encoded or obfuscated payloads
        tags:
            - attack.defense_evasion
            - attack.{technique_id_lower}
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains|any:
                    - 'frombase64string'
                    - '-encodedcommand'
                    - 'xor'
                    - 'chr('
                    - 'certutil -decode'
            condition: selection
        falsepositives:
            - Legitimate use of encoded scripts
        level: {level}
    """,
    "T1055": """\
        title: Process Injection - {technique_name} ({report_id})
        status: experimental
        description: Detects process injection patterns via CreateRemoteThread or WriteProcessMemory
        tags:
            - attack.defense_evasion
            - attack.{technique_id_lower}
        logsource:
            category: create_remote_thread
            product: windows
        detection:
            selection:
                SourceImage|contains|any:
                    - '\\temp\\'
                    - '\\appdata\\'
                    - '\\public\\'
            condition: selection
        falsepositives:
            - Legitimate debugging tools
        level: {level}
    """,
    "T1562.001": """\
        title: Security Tool Disabled - {technique_name} ({report_id})
        status: experimental
        description: Detects attempts to disable antivirus or EDR software
        tags:
            - attack.defense_evasion
            - attack.{technique_id_lower}
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains|any:
                    - 'Set-MpPreference -DisableRealtimeMonitoring $true'
                    - 'DisableAntiSpyware'
                    - 'DisableAntivirus'
                    - 'sc stop WinDefend'
                    - 'taskkill /f /im MsMpEng.exe'
            condition: selection
        falsepositives:
            - Rare legitimate admin tasks
        level: {level}
    """,
    "T1070.004": """\
        title: File Deletion / Log Clearing - {technique_name} ({report_id})
        status: experimental
        description: Detects anti-forensic file deletion or log clearing
        tags:
            - attack.defense_evasion
            - attack.{technique_id_lower}
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains|any:
                    - 'wevtutil cl'
                    - 'Clear-EventLog'
                    - 'del /f /s /q'
                    - 'fsutil usn deletejournal'
            condition: selection
        falsepositives:
            - Legitimate log management scripts
        level: {level}
    """,
    # Credential Access
    "T1003.001": """\
        title: LSASS Memory Access (Credential Dumping) - {technique_name} ({report_id})
        status: experimental
        description: Detects attempts to read LSASS memory for credential extraction
        tags:
            - attack.credential_access
            - attack.{technique_id_lower}
        logsource:
            category: process_access
            product: windows
        detection:
            selection:
                TargetImage|endswith: '\\lsass.exe'
                GrantedAccess|contains|any:
                    - '0x1010'
                    - '0x1410'
                    - '0x147a'
                    - '0x1fffff'
            condition: selection
        falsepositives:
            - AV and EDR products accessing LSASS
        level: {level}
    """,
    "T1003.003": """\
        title: NTDS.dit Access / DCSync - {technique_name} ({report_id})
        status: experimental
        description: Detects NTDS.dit access or DCSync replication attacks
        tags:
            - attack.credential_access
            - attack.{technique_id_lower}
        logsource:
            product: windows
            service: security
        detection:
            selection:
                EventID: 4662
                Properties|contains: '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
            condition: selection
        falsepositives:
            - Legitimate domain controller replication
        level: {level}
    """,
    "T1110": """\
        title: Brute Force / Password Spray - {technique_name} ({report_id})
        status: experimental
        description: Detects high-volume authentication failures indicative of brute force
        tags:
            - attack.credential_access
            - attack.{technique_id_lower}
        logsource:
            product: windows
            service: security
        detection:
            selection:
                EventID: 4625
            timeframe: 1m
            condition: selection | count() > 10
        falsepositives:
            - Misconfigured applications with wrong credentials
        level: {level}
    """,
    "T1558.003": """\
        title: Kerberoasting Attack - {technique_name} ({report_id})
        status: experimental
        description: Detects Kerberoasting via unusual TGS-REQ for service tickets
        tags:
            - attack.credential_access
            - attack.{technique_id_lower}
        logsource:
            product: windows
            service: security
        detection:
            selection:
                EventID: 4769
                TicketEncryptionType: '0x17'
                ServiceName|contains: '$'
            condition: selection
        falsepositives:
            - Legitimate Kerberos service ticket requests
        level: {level}
    """,
    # Lateral Movement
    "T1021.002": """\
        title: Lateral Movement via SMB/PsExec - {technique_name} ({report_id})
        status: experimental
        description: Detects lateral movement via SMB admin shares or PsExec
        tags:
            - attack.lateral_movement
            - attack.{technique_id_lower}
        logsource:
            product: windows
            service: security
        detection:
            selection:
                EventID: 7045
                ServiceName|contains|any:
                    - 'PSEXESVC'
                    - 'RemCom'
            condition: selection
        falsepositives:
            - Legitimate PsExec administrative use
        level: {level}
    """,
    "T1021.001": """\
        title: Lateral Movement via RDP - {technique_name} ({report_id})
        status: experimental
        description: Detects RDP-based lateral movement to internal hosts
        tags:
            - attack.lateral_movement
            - attack.{technique_id_lower}
        logsource:
            product: windows
            service: security
        detection:
            selection:
                EventID: 4624
                LogonType: 10
            condition: selection
        falsepositives:
            - Legitimate remote administration
        level: {level}
    """,
    # Command and Control
    "T1071.001": """\
        title: C2 HTTP/HTTPS Beacon Activity - {technique_name} ({report_id})
        status: experimental
        description: Detects HTTP/S-based C2 beaconing patterns
        tags:
            - attack.command_and_control
            - attack.{technique_id_lower}
        logsource:
            category: proxy
        detection:
            selection:
                c-useragent|contains|any:
                    - 'Mozilla/5.0 (Windows NT 6'
                    - 'curl/'
                    - 'python-requests'
            timeframe: 5m
            condition: selection | count() by cs-host > 20
        falsepositives:
            - Legitimate web browsers with frequent requests
        level: {level}
    """,
    "T1572": """\
        title: DNS / ICMP Tunneling - {technique_name} ({report_id})
        status: experimental
        description: Detects DNS or ICMP tunneling for C2 communication
        tags:
            - attack.command_and_control
            - attack.{technique_id_lower}
        logsource:
            category: dns
        detection:
            selection:
                query|re: '.*([a-z0-9]{{20,}}|\\.[a-z0-9]{{8,}}\\.).*'
            condition: selection
        falsepositives:
            - CDN domains with long subdomains
        level: {level}
    """,
    # Impact
    "T1486": """\
        title: Ransomware / File Encryption - {technique_name} ({report_id})
        status: critical
        description: Detects mass file encryption indicative of ransomware
        tags:
            - attack.impact
            - attack.{technique_id_lower}
        logsource:
            category: file_event
            product: windows
        detection:
            selection:
                TargetFilename|endswith|any:
                    - '.locked'
                    - '.encrypted'
                    - '.crypt'
                    - '.enc'
                    - '.ransom'
            timeframe: 1m
            condition: selection | count() by Image > 50
        falsepositives:
            - Unlikely — investigate any match immediately
        level: critical
    """,
    "T1490": """\
        title: Shadow Copy Deletion - {technique_name} ({report_id})
        status: experimental
        description: Detects deletion of shadow copies to inhibit recovery
        tags:
            - attack.impact
            - attack.{technique_id_lower}
        logsource:
            category: process_creation
            product: windows
        detection:
            selection_vssadmin:
                Image|endswith: '\\vssadmin.exe'
                CommandLine|contains: 'delete shadows'
            selection_wmic:
                Image|endswith: '\\wmic.exe'
                CommandLine|contains:
                    - 'shadowcopy'
                    - 'delete'
            condition: 1 of selection_*
        falsepositives:
            - Legitimate backup software cleanup
        level: critical
    """,
    "T1566.001": """\
        title: Spearphishing Attachment - {technique_name} ({report_id})
        status: experimental
        description: Detects Office documents with macros opened from mail clients
        tags:
            - attack.initial_access
            - attack.{technique_id_lower}
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                ParentImage|endswith|any:
                    - '\\OUTLOOK.EXE'
                    - '\\WINWORD.EXE'
                    - '\\EXCEL.EXE'
                Image|endswith|any:
                    - '\\powershell.exe'
                    - '\\cmd.exe'
                    - '\\wscript.exe'
            condition: selection
        falsepositives:
            - Rare legitimate macro-based automation from email
        level: {level}
    """,
    "T1190": """\
        title: Public-Facing Application Exploitation - {technique_name} ({report_id})
        status: experimental
        description: Detects exploitation attempts against web applications
        tags:
            - attack.initial_access
            - attack.{technique_id_lower}
        logsource:
            category: webserver
        detection:
            selection:
                c-uri|contains|any:
                    - '../'
                    - 'cmd='
                    - 'exec('
                    - 'union select'
                    - '<script>'
                    - '${{jndi:'
            condition: selection
        falsepositives:
            - Vulnerability scanners and pentest tools
        level: {level}
    """,
    # Exfiltration
    "T1041": """\
        title: Exfiltration Over C2 Channel - {technique_name} ({report_id})
        status: experimental
        description: Detects large data transfers over established C2 channels
        tags:
            - attack.exfiltration
            - attack.{technique_id_lower}
        logsource:
            category: network_connection
            product: windows
        detection:
            selection:
                Initiated: 'true'
                DestinationPort|contains|any:
                    - '443'
                    - '80'
                    - '8080'
            timeframe: 10m
            condition: selection | count() by DestinationIp > 100
        falsepositives:
            - Legitimate cloud backup or streaming
        level: {level}
    """,
}


def _safe_yaml_title(rule_text: str) -> str:
    """Quote the 'title:' line if its value contains a colon (YAML map ambiguity)."""
    import re

    def quote_if_needed(m: re.Match) -> str:
        value = m.group(1)
        if value.startswith('"') or value.startswith("'"):
            return m.group(0)  # already quoted
        if ":" in value:
            escaped = value.replace('"', '\\"')
            return f'title: "{escaped}"'
        return m.group(0)

    return re.sub(r"^title:\s*(.+)$", quote_if_needed, rule_text, flags=re.MULTILINE)


def _level_from_severity(severity: str) -> str:
    return {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "info": "informational",
    }.get(severity.lower(), "medium")


def _technique_id_url(tid: str) -> str:
    """Convert T1059.001 → T1059/001 for ATT&CK URLs."""
    return tid.replace(".", "/")


def generate_sigma(report: ThreatReport) -> str:
    """Return a multi-document Sigma YAML string for the report's techniques."""
    if not report.attck_techniques:
        return (
            "# No ATT&CK techniques mapped — Sigma rules could not be generated.\n"
            "# Run analysis with the --no-llm flag or provide richer text.\n"
        )

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    level = _level_from_severity(report.severity.value)

    generated_ids: set[str] = set()
    parts: list[str] = []

    parts.append(f"# ThreatLens Sigma Rules — Report {report.id}")
    parts.append(f"# Generated: {ts}")
    parts.append(f"# Source: {report.source}  |  Severity: {report.severity.value.upper()}")
    parts.append(f"# Title: {report.title}")
    parts.append("")

    for tech in report.attck_techniques:
        tid = tech.technique_id
        if tid in generated_ids:
            continue

        template = _SIGMA_TEMPLATES.get(tid)
        if template is None:
            # Try parent technique (e.g. T1059 for T1059.007)
            parent = tid.split(".")[0]
            template = _SIGMA_TEMPLATES.get(parent)

        if template is None:
            # Generic fallback
            parts.append(_safe_yaml_title(
                _generic_sigma(tid, tech.name, tech.tactic, report.id, level, ts)
            ))
            generated_ids.add(tid)
            parts.append("---")
            parts.append("")
            continue

        rule_text = _safe_yaml_title(textwrap.dedent(template).format(
            technique_id=tid,
            technique_id_lower=tid.lower().replace(".", "_"),
            technique_id_url=_technique_id_url(tid),
            technique_name=tech.name,
            report_id=report.id,
            level=level,
            date=ts,
        ).strip())

        parts.append(rule_text)
        parts.append("---")
        parts.append("")
        generated_ids.add(tid)

    if not generated_ids:
        parts.append("# No matching Sigma templates found for the detected techniques.")

    return "\n".join(parts)


def generate_sigma_rules(report: ThreatReport) -> list[str]:
    """Return a list of individual Sigma rule YAML strings for the report."""
    combined = generate_sigma(report)
    # Strip the comment header block (lines starting with # at the top)
    all_lines = combined.splitlines()
    start = 0
    for i, line in enumerate(all_lines):
        if line.strip() and not line.startswith("#"):
            start = i
            break
    body = "\n".join(all_lines[start:])
    # Split on YAML document separators
    parts = body.split("\n---\n")
    rules: list[str] = []
    for part in parts:
        stripped = part.strip()
        if not stripped:
            continue
        # Strip trailing document-separator lines
        rule_lines = stripped.splitlines()
        while rule_lines and rule_lines[-1].strip() in ("---", ""):
            rule_lines.pop()
        cleaned = "\n".join(rule_lines).strip()
        if not cleaned:
            continue
        # Only keep parts that have actual YAML key/value content
        non_comment = [l for l in cleaned.splitlines() if not l.startswith("#") and l.strip()]
        if non_comment:
            rules.append(cleaned)
    return rules


def _generic_sigma(
    tid: str, name: str, tactic: str, report_id: str, level: str, date: str
) -> str:
    tactic_tag = tactic.lower().replace(" ", "_")
    return textwrap.dedent(f"""\
        title: {name} - {tid} ({report_id})
        status: experimental
        description: >
            Detects activity consistent with MITRE ATT&CK {tid} ({name}).
            Mapped from ThreatLens report {report_id}.
        references:
            - https://attack.mitre.org/techniques/{_technique_id_url(tid)}/
        tags:
            - attack.{tactic_tag}
            - attack.{tid.lower().replace('.', '_')}
        logsource:
            category: process_creation
            product: windows
        detection:
            selection:
                CommandLine|contains|any:
                    - '{tid.lower()}'
                    - '{name.lower()[:30]}'
            condition: selection
        falsepositives:
            - Requires tuning based on environment
        level: {level}
        date: {date}
    """).strip()
