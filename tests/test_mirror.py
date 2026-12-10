"""The mirrored corpora: what lands, and what is refused.

A mirror is upstream's own files, copied verbatim. These tests pin the two
halves of that promise: a rule upstream really ships is kept (a check that
quietly thins a corpus is the failure mode, not a safe default), and
anything that does not read as a rule is refused with its reason.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))

import mirror  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Real lines from Emerging Threats Open.
ET_HTTP1 = (
    'alert http1 $HOME_NET any -> $EXTERNAL_NET any (msg:"ET ADWARE_PUP PUP/PUA OSSProxy HTTP Header"; '
    'flow:established,to_server; http.header; content:"X-OSSProxy"; classtype:policy-violation; sid:2001564; rev:15;)'
)
ET_TCP = (
    'alert tcp $HOME_NET any -> $EXTERNAL_NET 25 (msg:"ET MALWARE Pushdo Client"; flow:established,to_server; '
    'content:"|00 00 00|"; classtype:trojan-activity; sid:2008357; rev:4;)'
)
ET_GPL = (
    'alert tcp $EXTERNAL_NET any -> $HOME_NET 111 (msg:"GPL RPC portmap listing TCP 111"; flow:to_server,established; '
    'content:"|00 01 86 A0|"; classtype:rpc-portmap-decode; sid:1949; rev:9;)'
)


class Nids(unittest.TestCase):
    def test_every_app_layer_protocol_is_a_rule(self):
        """http1 is as real a protocol as tcp. A fixed list of protocols goes
        stale and silently drops thousands of rules — which it did."""
        for line in (ET_HTTP1, ET_TCP, ET_GPL):
            kept, dropped = mirror.validate_nids(line + "\n")
            self.assertEqual(dropped, {}, line[:60])
            self.assertIn("sid:", kept)

    def test_a_file_nothing_was_dropped_from_is_byte_for_byte_upstreams(self):
        """"Copied unmodified" has to be literally true: a reader checks a
        mirrored file against upstream's own, trailing bytes and all."""
        text = "# Emerging Threats\n#\n" + ET_TCP + "\n\n\n"
        kept, dropped = mirror.validate_nids(text)
        self.assertEqual(dropped, {})
        self.assertEqual(kept, text)

    def test_a_line_that_is_not_a_rule_is_dropped_with_its_reason(self):
        kept, dropped = mirror.validate_nids("alert tcp (this is not a rule)\n" + ET_TCP + "\n")
        self.assertEqual(len(dropped), 1)
        self.assertIn("not a Suricata rule", next(iter(dropped.values())))
        self.assertIn("sid:2008357", kept)

    def test_a_rule_with_no_sid_is_dropped(self):
        kept, dropped = mirror.validate_nids(ET_TCP.replace(" sid:2008357;", "") + "\n")
        self.assertIn("no sid", next(iter(dropped.values())))
        self.assertEqual(kept.strip(), "")

    def test_one_sid_lands_once(self):
        kept, dropped = mirror.validate_nids(ET_TCP + "\n" + ET_TCP + "\n")
        self.assertEqual(list(dropped.values()), ["sid 2008357 is already in this corpus"])
        self.assertEqual(kept.count("sid:2008357"), 1)

    def test_upstream_owns_the_low_sids(self):
        """The floor on a contribution's sid is about contributions. ET Open's
        GPL rules start at 1."""
        _kept, dropped = mirror.validate_nids(ET_GPL + "\n")
        self.assertEqual(dropped, {})


class Credentials(unittest.TestCase):
    """A rule may quote an adversary's stolen credential as the thing it
    matches on. It is nobody's live secret, but GitHub's push protection
    refuses a literal of that shape on this repository and on every fork, so
    the corpus could not be published at all. The line goes, with its reason;
    the corpus ships."""

    APT29 = (
        '#alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE APT29 Google Drive Authentication"; '
        'http.header; content:"refresh_token=1//0czAXEdbKrikVCgYIARAAGAwSNwF-L9IrjcOVo9aYPFogMEutV6W3cSJMh19"; '
        "sid:2037797; rev:1;)"
    )

    def test_the_line_that_quotes_one_is_dropped_with_its_reason(self):
        kept, dropped = mirror.validate_nids(self.APT29 + "\n" + ET_TCP + "\n")
        self.assertEqual(list(dropped.values()), ["it quotes a Google OAuth refresh token, which no repository can publish"])
        self.assertNotIn("refresh_token=1//0", kept)
        self.assertIn("sid:2008357", kept)

    def test_a_comment_is_not_a_way_past_it(self):
        """The real one is a commented-out rule. A check that only reads rules
        would have let it through and the push would still be refused."""
        _kept, dropped = mirror.validate_nids("# " + self.APT29 + "\n")
        self.assertTrue(dropped)

    def test_the_shapes_it_knows(self):
        for text, what in (
            ("client_secret=GOCSPX-abcdefghijklmnopqrstuvwxyz", "Google OAuth client secret"),
            ("AKIAIOSFODNN7EXAMPLE", "AWS access key id"),
            ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAwFfaKcVBqLPFGEnWGVuxIbhIsEZHTyzZvHfZDJQsZDEKLMNO",
             "private key"),
        ):
            self.assertIn(what, mirror.credential_like(text), text[:30])

    def test_a_detector_quoting_only_the_header_is_kept(self):
        """A secret-detection rule's own pattern quotes `-----BEGIN PRIVATE
        KEY-----`. Dropping those would drop the rules that find real keys,
        and push protection asks for the key material, not the header."""
        self.assertEqual(mirror.credential_like('pattern-regex: "-----BEGIN (RSA )?PRIVATE KEY-----"'), "")

    def test_an_ordinary_rule_is_not_a_credential(self):
        self.assertEqual(mirror.credential_like(ET_TCP), "")


class Ossec(unittest.TestCase):
    RULE = '<group name="syslog,">\n  <rule id="1002" level="2">\n    <description>Unknown problem</description>\n  </rule>\n</group>\n'

    def test_a_rule_file_lands(self):
        kept, dropped = mirror.validate_ossec(self.RULE)
        self.assertEqual(dropped, {})
        self.assertEqual(kept, self.RULE)

    def test_ossecs_own_files_are_not_well_formed_xml_and_still_land(self):
        """decoder.xml carries raw < and > inside <pcre2>. OSSEC's parser reads
        it; an XML parse here would throw away six of its files."""
        text = '<decoder name="x">\n  <pcre2>^\\S \\S+ (\\S+)[()*+,.:;\\<=>?\\[\\]!"\'#%&$|{}-](\\S+)$</pcre2>\n</decoder>\n'
        kept, dropped = mirror.validate_ossec(text)
        self.assertEqual(dropped, {})
        self.assertEqual(kept, text)

    def test_a_rule_without_a_numeric_id_is_refused(self):
        _kept, dropped = mirror.validate_ossec(self.RULE.replace('id="1002"', 'id="high"'))
        self.assertIn("numeric id and level", dropped["file"])

    def test_a_file_with_no_rule_and_no_decoder_is_refused(self):
        _kept, dropped = mirror.validate_ossec("<group></group>")
        self.assertEqual(dropped, {"file": "no <rule> and no <decoder>"})


class Sigma(unittest.TestCase):
    RULE = (
        "title: Zip A Folder With PowerShell\n"
        "id: 71ff406e-b633-4989-96ec-bc49d825a412\n"
        "status: test\n"
        "logsource:\n    product: windows\n"
        "detection:\n    selection:\n        Image|endswith: '\\\\powershell.exe'\n    condition: selection\n"
    )

    def test_a_rule_lands(self):
        kept, dropped = mirror.validate_sigma(self.RULE)
        self.assertEqual(dropped, {})
        self.assertEqual(kept, self.RULE)

    def test_an_id_may_carry_a_comment(self):
        """SigmaHQ writes `id: <uuid> # PowerShell Classic` on related rules."""
        kept, dropped = mirror.validate_sigma(self.RULE.replace("a412\n", "a412 # PowerShell Classic\n"))
        self.assertEqual(dropped, {})
        self.assertTrue(kept)

    def test_a_tab_inside_a_description_is_not_a_tab_in_the_indentation(self):
        text = self.RULE.replace("status: test\n", "description: padding with\ttab characters\n")
        kept, dropped = mirror.validate_sigma(text)
        self.assertEqual(dropped, {})
        self.assertTrue(kept)

    def test_a_tab_where_yaml_indents_is_refused(self):
        _kept, dropped = mirror.validate_sigma(self.RULE.replace("    selection:", "\tselection:"))
        self.assertEqual(dropped, {"file": "a tab where YAML indents"})

    def test_a_document_that_is_not_a_rule_is_refused(self):
        for text, why in (
            ("# Operation Wocao\n\nA report.\n", "no `title`"),
            (self.RULE.replace("id: 71ff406e-b633-4989-96ec-bc49d825a412\n", "id: 7\n"), "no `id` that is a UUID"),
            (self.RULE.replace("    condition: selection\n", ""), "its detection has no `condition`"),
        ):
            _kept, dropped = mirror.validate_sigma(text)
            self.assertEqual(dropped["file"], why)


class Opengrep(unittest.TestCase):
    """MicroHealth's built SAST bundle: a Semgrep-format YAML document."""

    HEADER = "# sast-rules bundle `product` — built by scripts/build.py; do not edit.\nrules:\n"
    RULE = (
        "- id: mh.gitlab.python_flask_rule-FlaskDebug\n"
        "  languages:\n"
        "  - python\n"
        "  pattern: $APP.run(..., debug=True, ...)\n"
        "  message: Running a Flask application in debug mode exposes the Werkzeug debugger.\n"
        "  severity: WARNING\n"
        "  metadata:\n"
        "    mh_source: gitlab\n"
        "    mh_license: MIT\n"
    )

    def bundle(self, *rules: str) -> str:
        return self.HEADER + "".join(rules)

    def test_a_bundle_nothing_was_dropped_from_is_byte_for_byte_upstreams(self):
        """"Copied unmodified" has to be literally true here too: the code
        scanner checks the bundle against the sha256 upstream recorded."""
        text = self.bundle(self.RULE)
        kept, dropped = mirror.validate_opengrep(text)
        self.assertEqual(dropped, {})
        self.assertEqual(kept, text)

    def test_the_real_bundle_shipped_in_dist_is_kept_whole(self):
        """A check that quietly thins the corpus is the failure mode."""
        path = os.path.join(ROOT, "dist", "sast", "microhealth", "product.yaml")
        if not os.path.exists(path):
            self.skipTest("the sast mirror has not been built here")
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        kept, dropped = mirror.validate_opengrep(text)
        self.assertEqual(dropped, {})
        self.assertEqual(kept, text)
        self.assertGreater(mirror._count("opengrep", text), 100)

    def test_a_rule_missing_what_opengrep_needs_is_dropped_with_its_reason(self):
        for gone, why in (
            ("  message: Running a Flask application in debug mode exposes the Werkzeug debugger.\n", "no `message`"),
            ("  languages:\n  - python\n", "no `languages`"),
            ("  severity: WARNING\n", "no `severity` of INFO, WARNING or ERROR"),
            ("  pattern: $APP.run(..., debug=True, ...)\n", "nothing to match on"),
        ):
            bad = self.RULE.replace(gone, "")
            self.assertNotEqual(bad, self.RULE, gone)
            kept, dropped = mirror.validate_opengrep(self.bundle(bad))
            self.assertIn(why, dropped["mh.gitlab.python_flask_rule-FlaskDebug"])
            self.assertNotIn("FlaskDebug", kept)

    def test_a_rule_under_a_licence_dist_does_not_allow_never_lands(self):
        """The Opengrep registry's rules are LGPL-2.1 with the Commons
        Clause: internal-only, and never republished from here."""
        bad = self.RULE.replace("mh_license: MIT", "mh_license: LGPL-2.1-only+Commons-Clause")
        kept, dropped = mirror.validate_opengrep(self.bundle(bad, self.RULE.replace("FlaskDebug", "Other")))
        self.assertIn("is not one licenses.json allows", dropped["mh.gitlab.python_flask_rule-FlaskDebug"])
        self.assertIn("Other", kept)

    def test_a_rule_that_names_no_licence_never_lands(self):
        """Rule 1: no licence read is not the same as a licence that is fine."""
        bad = self.RULE.replace("    mh_license: MIT\n", "")
        _kept, dropped = mirror.validate_opengrep(self.bundle(bad))
        self.assertIn("no `mh_license`", dropped["mh.gitlab.python_flask_rule-FlaskDebug"])

    def test_one_id_lands_once(self):
        kept, dropped = mirror.validate_opengrep(self.bundle(self.RULE, self.RULE))
        self.assertIn("is already in this corpus", dropped["mh.gitlab.python_flask_rule-FlaskDebug"])
        self.assertEqual(mirror._count("opengrep", kept), 1)

    def test_a_document_that_holds_no_rule_is_refused(self):
        for text, why in (
            ("# just a header\nrules:\n", "no rule"),
            (self.RULE, "no top-level `rules:`"),
        ):
            kept, dropped = mirror.validate_opengrep(text)
            self.assertIn(why, dropped["file"])
            self.assertEqual(kept, "")


class Pins(unittest.TestCase):
    def test_a_mirror_is_pinned_to_something_a_person_can_check(self):
        import json

        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        doc = json.load(open(os.path.join(root, "sources.json")))
        self.assertTrue(doc["mirrors"])
        for mid, m in doc["mirrors"].items():
            self.assertIn(m["kind"], ("github", "tarball"), mid)
            self.assertTrue(m["license"], mid)
            self.assertTrue(m["note"], mid)
            self.assertTrue(mirror.pin_of(m), mid)
            self.assertIn(m.get("validate"), mirror.VALIDATORS, mid)
            if m["kind"] == "tarball":
                self.assertRegex(m["sha256"], r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main()
