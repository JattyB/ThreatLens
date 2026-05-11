"""Unit tests for MITRE ATT&CK technique mapping.

Testing concepts:
- Test with known-good inputs (specific technique keywords)
- Test with known-bad inputs (no techniques should match)
- Test ranking: more keyword hits = higher ranking
"""

import pytest
from threatlens.core.attck_mapper import map_to_attck, get_tactic_summary


class TestTechniqueMapping:

    @pytest.mark.parametrize("text,expected_id", [
        ("spearphishing emails with malicious attachments", "T1566.001"),
        ("PowerShell encoded command execution", "T1059.001"),
        ("Mimikatz to dump LSASS credentials", "T1003.001"),
        ("LockBit ransomware encrypted files ransom note", "T1486"),
        ("PsExec for lateral movement via SMB", "T1021.002"),
        ("DNS tunneling for exfiltration", "T1572"),
        ("registry run key persistence", "T1547.001"),
        ("UAC bypass for privilege escalation", "T1548.002"),
    ])
    def test_specific_technique_detection(self, text, expected_id):
        techniques = map_to_attck(text)
        ids = {t.technique_id for t in techniques}
        assert expected_id in ids, f"Expected {expected_id} for text: {text}"

    def test_no_false_positives_on_benign_text(self):
        techniques = map_to_attck("The weather is sunny and birds are singing.")
        assert len(techniques) == 0

    def test_multiple_techniques_from_complex_text(self, apt29_text):
        techniques = map_to_attck(apt29_text)
        assert len(techniques) >= 4, "Complex advisory should map to 4+ techniques"

    def test_top_n_limit(self):
        text = "spearphishing PowerShell Mimikatz PsExec ransomware DNS tunnel"
        techniques_3 = map_to_attck(text, top_n=3)
        techniques_10 = map_to_attck(text, top_n=10)
        assert len(techniques_3) <= 3
        assert len(techniques_10) >= len(techniques_3)

    def test_relevance_contains_matched_keywords(self):
        techniques = map_to_attck("PowerShell encoded command")
        ps = next((t for t in techniques if t.technique_id == "T1059.001"), None)
        assert ps is not None
        assert "powershell" in ps.relevance.lower()


class TestTacticSummary:

    def test_groups_by_tactic(self, apt29_text):
        techniques = map_to_attck(apt29_text)
        summary = get_tactic_summary(techniques)
        assert isinstance(summary, dict)
        assert len(summary) >= 2, "Should have multiple tactics"

    def test_empty_input(self):
        summary = get_tactic_summary([])
        assert summary == {}
