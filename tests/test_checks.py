import hashlib
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import checks  # noqa: E402
import yara_split  # noqa: E402

H = "a" * 63 + "1"
MARK = "Tueri Threat Signatures contribution. License: MIT. "


def prov(kind, **extra):
    return {"kind": kind, "name": "x", "family": "Emotet", "origin": "report", "confirmed": "person", "ai_confidence": 0.9, "checks": {}, "references": ["https://example.org/a"], "date": "2026-12-09", "license": "MIT", **extra}


def rule_file(kind, content, ext, **extra):
    ident = hashlib.sha256(checks.normalise(kind, content).encode()).hexdigest()
    head = {"yar": "//", "rules": "#", "yaml": "#"}.get(ext)
    p = MARK + json.dumps(prov(kind, **extra), sort_keys=True)
    text = f"<!-- {p} -->\n{content}" if ext == "xml" else f"{head} {p}\n{content}"
    return f"contributions/{kind}/{ident}.{ext}", text


class Contributions(unittest.TestCase):
    def test_a_sound_hash(self):
        text = json.dumps({**prov("sha256"), "sha256": H})
        self.assertEqual(checks.verify(f"contributions/sha256/{H}.json", text), [])

    def test_the_empty_file_and_a_wrong_name(self):
        e = checks.EMPTY_SHA256
        self.assertTrue(checks.verify(f"contributions/sha256/{e}.json", json.dumps({**prov("sha256"), "sha256": e})))
        self.assertTrue(checks.verify(f"contributions/sha256/{'b' * 64}.json", json.dumps({**prov("sha256"), "sha256": H})))

    def test_provenance_may_not_carry_host_data(self):
        text = json.dumps({**prov("sha256", host="web-1"), "sha256": H})
        self.assertTrue(any("host" in e for e in checks.verify(f"contributions/sha256/{H}.json", text)))
        text = json.dumps({**prov("sha256", family="/home/alice/x"), "sha256": H})
        self.assertTrue(checks.verify(f"contributions/sha256/{H}.json", text))

    def test_yara(self):
        path, text = rule_file("yara", 'rule t { strings: $a = "EVILSTRING" condition: $a }', "yar")
        self.assertEqual(checks.verify(path, text), [])
        path, text = rule_file("yara", 'rule t { strings: $a = "MZ" condition: $a }', "yar")
        self.assertTrue(checks.verify(path, text))
        path, text = rule_file("yara", 'global rule t { strings: $a = "EVILSTRING" condition: $a }', "yar")
        self.assertTrue(checks.verify(path, text))

    def test_nids(self):
        good = 'alert dns any any -> any any (msg:"Tueri: c2"; dns.query; content:"c2.example"; sid:9000200; rev:1;)'
        self.assertEqual(checks.verify(*rule_file("nids", good, "rules")), [])
        self.assertTrue(checks.verify(*rule_file("nids", good.replace("9000200", "2000200"), "rules")))

    def test_hids(self):
        good = '<rule id="100500" level="10">\n  <match>evil-tool</match>\n  <description>Tueri: x</description>\n</rule>'
        self.assertEqual(checks.verify(*rule_file("hids", good, "xml")), [])
        self.assertTrue(checks.verify(*rule_file("hids", "<rule id=", "xml")))

    def test_hids_refuses_entities(self):
        rule = '<rule id="100001" level="5"><description>&x;</description></rule>'
        for dtd in ('<!DOCTYPE g [<!ENTITY x "y">]>', '<!DOCTYPE g [<!ENTITY x SYSTEM "file:///etc/passwd">]>', '<!ENTITY x "y">'):
            for text in (dtd + rule, "</group>" + dtd + "<group>" + rule, '<?xml version="1.0"?>' + dtd + rule):
                self.assertIn("not well-formed XML", checks.check_hids(text) or "")

    def test_a_long_run_of_spaces_does_not_stall_the_splitter(self):
        # In a child process: a regression would otherwise hang the suite.
        code = "import yara_split; yara_split.split('rule a :' + ' ' * 200000 + '!'); yara_split.split('private ' * 25000)"
        subprocess.run([sys.executable, "-c", code], cwd=os.path.dirname(checks.__file__), check=True, timeout=20)

    def test_rule_tags(self):
        for head in ("rule a : t1 t2 {", "rule a:t1 t2{", "private global rule a\n:\n t1\n t2 \n{"):
            r = yara_split.split(head + " condition: true }")[0]
            self.assertEqual((r.name, r.tags), ("a", {"t1", "t2"}))

    def test_sast(self):
        good = "rules:\n  - id: t.eval\n    message: eval\n    severity: ERROR\n    languages: [python]\n    pattern: eval($X)\n"
        self.assertEqual(checks.verify(*rule_file("sast", good, "yaml")), [])
        self.assertTrue(checks.verify(*rule_file("sast", "rules:\n  - id: x\n", "yaml")))

    def test_licence_words_match_tueri_core(self):
        for t, want in {"MIT": "MIT", "Detection Rule License 1.1": "DRL-1.1", "CC BY-NC 4.0": "", "GPL-3.0": "", "Apache License, Version 2.0": "Apache-2.0", "BSD-3-Clause": "BSD-3-Clause", "": ""}.items():
            self.assertEqual(checks.license_id(t), want, t)


class Splitter(unittest.TestCase):
    SRC = '''import "pe"
// rule commented { condition: true }
private rule base { strings: $a = "{not a brace" condition: $a }
rule uses_base : tag1 tag2 {
    meta:
        author = "someone"
        license = "MIT"
    strings:
        $r = /ab{2,3}c\\}/
        $h = { 4D 5A [2-4] 90 }
    condition:
        base and pe.is_pe and $r and $h
}
rule ext { condition: filename == "x.exe" }
'''

    def test_split(self):
        rules = yara_split.split(self.SRC)
        self.assertEqual([r.name for r in rules], ["base", "uses_base", "ext"])
        self.assertTrue(rules[0].private)
        self.assertEqual(rules[1].meta["author"], "someone")
        self.assertEqual(rules[1].imports, {"pe"})
        self.assertEqual(yara_split.references(rules[1], {"base", "uses_base", "ext"}), {"base"})
        self.assertFalse(yara_split.uses_externals(rules[1]))
        self.assertTrue(yara_split.uses_externals(rules[2]))

    def test_add_meta(self):
        r = yara_split.split(self.SRC)[1]
        text = yara_split.add_meta(r, [("source", "x")])
        self.assertIn('source = "x"', text)
        self.assertEqual(yara_split.split(text)[0].meta["source"], "x")
        r0 = yara_split.split('rule n { condition: true }')[0]
        self.assertEqual(yara_split.split(yara_split.add_meta(r0, [("a", "b")]))[0].meta, {"a": "b"})


if __name__ == "__main__":
    unittest.main()
