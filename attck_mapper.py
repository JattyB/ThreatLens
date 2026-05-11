"""MITRE ATT&CK technique mapper.

Maps threat intelligence text to ATT&CK techniques using a curated keyword-to-technique
mapping. This provides a fast, deterministic baseline that the LLM then validates and
enriches with contextual reasoning.

Design rationale:
  - Full ATT&CK STIX data is 50MB+ — too heavy for a CLI tool
  - Instead we curate the most commonly encountered techniques (top ~80)
  - Each technique has keyword patterns that trigger a match
  - The LLM then reviews matches and adds techniques missed by keywords
  - This hybrid approach balances speed, accuracy, and cost

In a production environment, you'd load the full STIX bundle from
https://github.com/mitre/cti and use proper STIX matching. For a portfolio
project, the curated approach demonstrates understanding of ATT&CK while
keeping the codebase focused.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from threatlens.models import ATTCKTechnique


@dataclass(frozen=True)
class TechniqueSignature:
    """A technique with its keyword triggers."""
    technique_id: str
    name: str
    tactic: str
    keywords: list[str]


# ---------------------------------------------------------------------------
# Curated technique signatures — top techniques by frequency in real CTI reports
# Organized by tactic for readability
# ---------------------------------------------------------------------------

TECHNIQUE_SIGNATURES: list[TechniqueSignature] = [
    # --- Reconnaissance ---
    TechniqueSignature("T1595", "Active Scanning", "Reconnaissance",
                       ["port scan", "nmap", "masscan", "scanning", "network scan"]),
    TechniqueSignature("T1589", "Gather Victim Identity", "Reconnaissance",
                       ["credential harvesting", "employee data", "linkedin scraping"]),
    TechniqueSignature("T1592", "Gather Victim Host Info", "Reconnaissance",
                       ["fingerprinting", "os detection", "service enumeration"]),

    # --- Resource Development ---
    TechniqueSignature("T1583", "Acquire Infrastructure", "Resource Development",
                       ["bulletproof hosting", "purchased domain", "rented server"]),
    TechniqueSignature("T1588.001", "Obtain Capabilities: Malware", "Resource Development",
                       ["purchased malware", "malware-as-a-service", "maas"]),

    # --- Initial Access ---
    TechniqueSignature("T1566.001", "Phishing: Spearphishing Attachment", "Initial Access",
                       ["spearphishing", "malicious attachment", "phishing email",
                        "weaponized document", "macro-enabled"]),
    TechniqueSignature("T1566.002", "Phishing: Spearphishing Link", "Initial Access",
                       ["phishing link", "malicious url", "credential phishing",
                        "fake login"]),
    TechniqueSignature("T1190", "Exploit Public-Facing Application", "Initial Access",
                       ["exploit", "rce", "remote code execution", "sql injection",
                        "cve-", "vulnerability exploit", "web shell"]),
    TechniqueSignature("T1133", "External Remote Services", "Initial Access",
                       ["vpn compromise", "rdp exposed", "remote desktop", "citrix"]),
    TechniqueSignature("T1078", "Valid Accounts", "Initial Access",
                       ["stolen credentials", "credential stuffing", "valid account",
                        "compromised account", "leaked password"]),
    TechniqueSignature("T1189", "Drive-by Compromise", "Initial Access",
                       ["drive-by", "watering hole", "compromised website", "exploit kit"]),
    TechniqueSignature("T1195", "Supply Chain Compromise", "Initial Access",
                       ["supply chain", "trojanized update", "compromised package",
                        "dependency confusion"]),

    # --- Execution ---
    TechniqueSignature("T1059.001", "PowerShell", "Execution",
                       ["powershell", "invoke-expression", "iex", "encoded command",
                        "bypass executionpolicy"]),
    TechniqueSignature("T1059.003", "Windows Command Shell", "Execution",
                       ["cmd.exe", "command shell", "batch file", "bat file"]),
    TechniqueSignature("T1059.005", "Visual Basic", "Execution",
                       ["vba macro", "vbscript", "macro-enabled", "auto_open"]),
    TechniqueSignature("T1059.007", "JavaScript", "Execution",
                       ["wscript", "cscript", "jscript", "javascript dropper"]),
    TechniqueSignature("T1204", "User Execution", "Execution",
                       ["user clicked", "opened attachment", "social engineering",
                        "lure document"]),
    TechniqueSignature("T1053", "Scheduled Task/Job", "Execution",
                       ["scheduled task", "cron job", "schtasks", "at.exe"]),

    # --- Persistence ---
    TechniqueSignature("T1547.001", "Registry Run Keys", "Persistence",
                       ["run key", "runonce", "registry persistence",
                        "hklm\\software\\microsoft\\windows\\currentversion\\run"]),
    TechniqueSignature("T1543.003", "Windows Service", "Persistence",
                       ["malicious service", "service installation", "sc create"]),
    TechniqueSignature("T1136", "Create Account", "Persistence",
                       ["created account", "backdoor account", "rogue admin"]),
    TechniqueSignature("T1505.003", "Web Shell", "Persistence",
                       ["web shell", "webshell", "china chopper", "c99", "aspx shell"]),

    # --- Privilege Escalation ---
    TechniqueSignature("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation",
                       ["privilege escalation", "lpe", "local privilege",
                        "kernel exploit", "elevation of privilege"]),
    TechniqueSignature("T1548.002", "UAC Bypass", "Privilege Escalation",
                       ["uac bypass", "uac elevation", "fodhelper", "eventvwr"]),

    # --- Defense Evasion ---
    TechniqueSignature("T1027", "Obfuscated Files", "Defense Evasion",
                       ["obfuscated", "packed", "encoded payload", "base64 encoded",
                        "xor encrypted"]),
    TechniqueSignature("T1070.004", "File Deletion", "Defense Evasion",
                       ["deleted logs", "file deletion", "cleanup", "anti-forensic"]),
    TechniqueSignature("T1562.001", "Disable Security Tools", "Defense Evasion",
                       ["disabled antivirus", "killed edr", "tamper protection",
                        "disabled defender"]),
    TechniqueSignature("T1036", "Masquerading", "Defense Evasion",
                       ["masquerading", "renamed binary", "fake process name",
                        "svchost impersonation"]),
    TechniqueSignature("T1055", "Process Injection", "Defense Evasion",
                       ["process injection", "dll injection", "process hollowing",
                        "thread injection", "reflective loading"]),
    TechniqueSignature("T1140", "Deobfuscate/Decode", "Defense Evasion",
                       ["deobfuscate", "decode payload", "decrypt payload",
                        "certutil -decode"]),

    # --- Credential Access ---
    TechniqueSignature("T1003.001", "OS Credential Dumping: LSASS", "Credential Access",
                       ["mimikatz", "lsass", "credential dump", "sekurlsa",
                        "procdump lsass"]),
    TechniqueSignature("T1003.003", "OS Credential Dumping: NTDS", "Credential Access",
                       ["ntds.dit", "domain controller dump", "dcsync", "secretsdump"]),
    TechniqueSignature("T1110", "Brute Force", "Credential Access",
                       ["brute force", "password spray", "credential stuffing",
                        "dictionary attack"]),
    TechniqueSignature("T1558.003", "Kerberoasting", "Credential Access",
                       ["kerberoast", "spn", "service ticket", "tgs"]),

    # --- Discovery ---
    TechniqueSignature("T1087", "Account Discovery", "Discovery",
                       ["net user", "whoami", "account enumeration", "domain admins"]),
    TechniqueSignature("T1082", "System Information Discovery", "Discovery",
                       ["systeminfo", "hostname", "system enumeration"]),
    TechniqueSignature("T1018", "Remote System Discovery", "Discovery",
                       ["network scanning", "ping sweep", "arp scan",
                        "lateral discovery"]),

    # --- Lateral Movement ---
    TechniqueSignature("T1021.001", "Remote Services: RDP", "Lateral Movement",
                       ["rdp lateral", "remote desktop", "mstsc"]),
    TechniqueSignature("T1021.002", "Remote Services: SMB", "Lateral Movement",
                       ["smb lateral", "psexec", "smbexec", "admin share"]),
    TechniqueSignature("T1021.006", "Remote Services: WinRM", "Lateral Movement",
                       ["winrm", "wsman", "evil-winrm", "enter-pssession"]),
    TechniqueSignature("T1570", "Lateral Tool Transfer", "Lateral Movement",
                       ["tool transfer", "copied payload", "staged malware"]),

    # --- Collection ---
    TechniqueSignature("T1560", "Archive Collected Data", "Collection",
                       ["zip archive", "rar archive", "7zip", "compressed data"]),
    TechniqueSignature("T1114", "Email Collection", "Collection",
                       ["email collection", "mailbox access", "owa", "exchange"]),
    TechniqueSignature("T1119", "Automated Collection", "Collection",
                       ["automated collection", "data staging", "bulk harvest"]),

    # --- Command and Control ---
    TechniqueSignature("T1071.001", "Application Layer Protocol: Web", "Command and Control",
                       ["c2 http", "c2 https", "beacon", "command and control",
                        "c2 server", "c&c"]),
    TechniqueSignature("T1573", "Encrypted Channel", "Command and Control",
                       ["encrypted c2", "ssl c2", "tls tunnel", "encrypted channel"]),
    TechniqueSignature("T1105", "Ingress Tool Transfer", "Command and Control",
                       ["downloaded tool", "staged payload", "certutil download",
                        "bitsadmin transfer"]),
    TechniqueSignature("T1572", "Protocol Tunneling", "Command and Control",
                       ["dns tunnel", "icmp tunnel", "protocol tunnel", "ngrok"]),
    TechniqueSignature("T1090", "Proxy", "Command and Control",
                       ["proxy c2", "tor", "socks proxy", "reverse proxy"]),
    TechniqueSignature("T1219", "Remote Access Software", "Command and Control",
                       ["anydesk", "teamviewer", "remote access tool", "rat"]),

    # --- Exfiltration ---
    TechniqueSignature("T1041", "Exfiltration Over C2", "Exfiltration",
                       ["exfiltration", "data theft", "data exfil", "stolen data"]),
    TechniqueSignature("T1567", "Exfiltration Over Web Service", "Exfiltration",
                       ["cloud upload", "mega.nz", "pastebin", "exfil cloud"]),
    TechniqueSignature("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration",
                       ["dns exfil", "icmp exfil", "ftp exfil"]),

    # --- Impact ---
    TechniqueSignature("T1486", "Data Encrypted for Impact", "Impact",
                       ["ransomware", "encrypted files", "ransom note",
                        "file encryption", "lockbit", "conti", "revil", "blackcat"]),
    TechniqueSignature("T1490", "Inhibit System Recovery", "Impact",
                       ["deleted shadow copies", "vssadmin delete", "bcdedit",
                        "recovery disabled"]),
    TechniqueSignature("T1489", "Service Stop", "Impact",
                       ["stopped services", "killed processes", "service disruption"]),
    TechniqueSignature("T1529", "System Shutdown/Reboot", "Impact",
                       ["forced reboot", "shutdown /r", "system wipe"]),
    TechniqueSignature("T1531", "Account Access Removal", "Impact",
                       ["locked accounts", "password changed", "access revoked"]),
]


def map_to_attck(text: str, top_n: int = 10) -> list[ATTCKTechnique]:
    """Map threat intelligence text to MITRE ATT&CK techniques.

    Uses keyword matching against curated technique signatures. Each technique
    gets a relevance score based on how many of its keywords appear in the text.
    Returns the top N matches.

    Args:
        text: Raw or analyzed threat text.
        top_n: Maximum number of techniques to return.

    Returns:
        List of ATTCKTechnique objects sorted by match strength (descending).
    """
    text_lower = text.lower()
    matches: list[tuple[int, TechniqueSignature]] = []

    for sig in TECHNIQUE_SIGNATURES:
        # Count how many keywords match
        hit_count = sum(1 for kw in sig.keywords if kw.lower() in text_lower)
        if hit_count > 0:
            matches.append((hit_count, sig))

    # Sort by number of keyword hits, descending
    matches.sort(key=lambda x: x[0], reverse=True)

    techniques: list[ATTCKTechnique] = []
    for hit_count, sig in matches[:top_n]:
        # Build relevance explanation from matched keywords
        matched_kws = [kw for kw in sig.keywords if kw.lower() in text_lower]
        relevance = f"Matched {hit_count} keyword(s): {', '.join(matched_kws[:5])}"

        techniques.append(ATTCKTechnique(
            technique_id=sig.technique_id,
            name=sig.name,
            tactic=sig.tactic,
            relevance=relevance,
        ))

    return techniques


def get_tactic_summary(techniques: list[ATTCKTechnique]) -> dict[str, list[str]]:
    """Group techniques by tactic for reporting.

    Returns a dict like:
    {
        "Initial Access": ["T1566.001 - Phishing: Spearphishing Attachment"],
        "Execution": ["T1059.001 - PowerShell"],
        ...
    }
    """
    summary: dict[str, list[str]] = {}
    for tech in techniques:
        if tech.tactic not in summary:
            summary[tech.tactic] = []
        summary[tech.tactic].append(f"{tech.technique_id} — {tech.name}")
    return summary
