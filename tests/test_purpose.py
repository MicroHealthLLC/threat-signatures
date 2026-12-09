"""The gate that keeps a rule which is not a verdict out of dist/.

The rules below are the ones that really did it: on 2026-12-09 a fleet
raised 2,350 quarantine proposals and every one was a person's own file
(Ansible modules, node_modules, .pyc files, fonts, object files, READMEs),
raised by 51 community rules. Each case here is one of those rules, cut to
what decides it. Mirrors Tueri Core's agent-go/internal/avdefs/purpose_test.go.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import purpose  # noqa: E402
import yara_split  # noqa: E402


def why(src: str):
    r = yara_split.split(src)[0]
    return purpose.hunting(r.name, r.meta, r.tags, r.condition) or purpose.all_strings_common(r.text)


HUNTING = {
    "a name that says hunt": 'rule nix_rust_hunt { strings: $s1 = "rustc version" condition: $s1 }',
    "a threat-hunting prefix": 'rule TH_AntiVM_MassHunt_2026 { strings: $a = "ZqxjkwMarker" condition: $a }',
    "suspicious, not a verdict": 'rule Suspicious_Process { strings: $a = "ZqxjkwMarker" condition: $a }',
    "a capability": 'rule Capability_Embedded_Lua { strings: $a = "LUA_INIT" condition: $a }',
    "a technique": "rule meth_get_eip { strings: $x = { e8 00 00 00 00 58 } condition: $x }",
    "identification, not malware": 'rule Detect_PyInstaller { strings: $a = "_MEIPASS2" condition: $a }',
    "a tool a pen tester runs": 'rule MAC_PUA_AppleScript_Compiled { strings: $a = "FasdUAS" condition: $a }',
    "an exploit, not a family": 'rule CVE_2026_2441_FontFeatureValues { strings: $a = "ZqxjkwMarker" condition: $a }',
    "written by a machine": 'rule MULTI_Malware_ForgeAuto_4f67e0b3 { strings: $a = "ZqxjkwMarker" condition: $a }',
    "one upload kept as a rule": 'rule LIN_Sample_Unique_586960df { strings: $a = "ZqxjkwMarker" condition: $a }',
    "mined by a machine": 'rule VIGIA_PEASS_NG_d7288d76 { meta: author = "VIG-IA - Cognitive Threat Intelligence" strings: $a = "ZqxjkwMarker" condition: $a }',
    "yarGen wrote it": 'rule GRIZZLY_Malware_1 { meta: description = "Auto-generated rule - file x.dll" strings: $a = "ZqxjkwMarker" condition: $a }',
    "its author names its false positives": 'rule Disable_Defender { meta: false_positives = "Files modifying Defender for legitimate purposes" strings: $a = "Set-MpPreference -DisableRealtimeMonitoring" condition: $a }',
    "its author scores it low": 'rule Thing { meta: score = "50" strings: $a = "ZqxjkwMarker" condition: $a }',
    "its description says possible": 'rule PickleOrNot { meta: description = "indicators of possible malicious intent" strings: $a = "ccommands" condition: $a }',
    "no string at all": "rule pe_no_import_table { condition: pe.is_pe and pe.number_of_imports == 0 }",
    "a tag": 'rule Zq_Thing : hunting { strings: $a = "ZqxjkwMarker" condition: $a }',
    # Every string a word ordinary files contain: YARAify's
    # NSVPS_Hydra_SSH_Bruteforce, which quarantined every Ansible module
    # that configures sshd.
    "all common words": 'rule NSVPS_Hydra_SSH { strings: $u1 = "root" $u2 = "admin" $p1 = "123456" $p2 = "password" $h = "libssh" condition: $h and 2 of ($u*, $p*) }',
    "a short literal": 'rule Zq_Short { strings: $a = "eval(" condition: $a }',
    "a loose hex": "rule Zq_Hex { strings: $a = { 4D ?? ?? 5A ?? } condition: $a }",
}

DETECTION = {
    "a family": 'rule WIN_Malware_XWorm { strings: $a = "XWorm V3.1" condition: $a }',
    "a tool's strings": 'rule HKTL_Mimikatz { strings: $a = "sekurlsa::logonpasswords" condition: $a }',
    "a family whose name holds a token": 'rule INDICATOR_KB_ID_Ransomware_BlackHunt { strings: $a = "BlackHuntRansom" condition: $a }',
    "a certificate serial": 'rule INDICATOR_KB_CERT_56203db0 { condition: for any i in (0..pe.number_of_signatures) : (pe.signatures[i].serial == "56:20:3d:b0") }',
    "a content hash": 'rule Known_Sample { condition: hash.sha256(0, filesize) == "ab" }',
    "scored high": 'rule Thing2 { meta: score = "80" strings: $a = "ZqxjkwMarker" condition: $a }',
    "no false positives known": 'rule Thing3 { meta: false_positives = "Unknown" strings: $a = "ZqxjkwMarker" condition: $a }',
    "what the malware does, not who wrote the rule": 'rule cerber_evasion { meta: description = "Evades detection by machine learning applications" strings: $a = "CerberRansom" condition: $a }',
    "one string nobody else uses": 'rule Zq_Specific { strings: $a = "encrypted" $b = "SharpHostInfo" condition: all of them }',
}


class Purpose(unittest.TestCase):
    def test_a_rule_that_is_not_a_verdict_is_named_and_dropped(self):
        for name, src in HUNTING.items():
            with self.subTest(name):
                self.assertTrue(why(src), f"{name}: kept as a verdict")

    def test_a_verdict_about_a_file_is_kept(self):
        for name, src in DETECTION.items():
            with self.subTest(name):
                self.assertIsNone(why(src), name)

    def test_the_reason_says_what_the_rule_is(self):
        self.assertIn("hunting", why(HUNTING["a name that says hunt"]))
        self.assertIn("ordinary files contain", why(HUNTING["all common words"]))

    def test_a_name_is_split_on_its_separators_only(self):
        self.assertEqual(purpose.name_tokens("TH_AntiVM_MassHunt_Win_2026"), ["th", "antivm", "masshunt", "win", "2026"])

    def test_the_common_word_list_loads(self):
        words = purpose.common_words()
        self.assertGreater(len(words), 40000)
        self.assertIn("encrypted", words)
        self.assertNotIn("sharphostinfo", words)


if __name__ == "__main__":
    unittest.main()
