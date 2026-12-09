"""The builder on synthetic sources: licences per rule, dedupe, dependencies."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import build  # noqa: E402

A = b'''rule keep_me { meta: author = "a" strings: $a = "EVILSTRING1" condition: $a }
rule nc_rule { meta: license = "CC BY-NC 4.0" strings: $a = "EVILSTRING2" condition: $a }
private rule p { strings: $a = "EVILSTRING3" condition: $a }
rule needs_p { strings: $a = "EVILSTRING4" condition: p and $a }
rule needs_ext { condition: filepath contains "x" }
'''
B = b'''rule keep_me { strings: $a = "OTHER" condition: $a }
rule copy_of_keep { meta: author = "b" strings: $a = "EVILSTRING1" condition: $a }
'''
SOURCES = {"sources": {
    "one": {"repo": "o/one", "branch": "main", "commit": "1" * 40, "license": "MIT", "copyright": "x", "include": {"yara": ["**"], "sha256": ["**/h.txt"]}},
    "two": {"repo": "o/two", "branch": "main", "commit": "2" * 40, "license": "GPL-3.0", "copyright": "y", "include": {"yara": ["**"]}},
    "three": {"repo": "o/three", "branch": "main", "commit": "3" * 40, "license": "BSD-2-Clause", "copyright": "z", "include": {"yara": ["**"]}},
}}
FILES = {
    "o/one": {"r.yar": A, "x/h.txt": ("a" * 64 + "\n" + build.checks.EMPTY_SHA256 + "\nnot a hash\n").encode()},
    "o/two": {"r.yar": b'rule gpl_rule { strings: $a = "EVILSTRING5" condition: $a }'},
    "o/three": {"r.yar": B},
}


class Build(unittest.TestCase):
    def setUp(self):
        real = build.load
        self.p = mock.patch.object(build, "load", lambda n: SOURCES if n == "sources.json" else {"rules": {"needs_p_x": "test"}} if n == "exclusions.json" else real(n))
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def test_build(self):
        r = build.build(files_of=lambda repo, commit: FILES[repo])
        yar = r["dist"]["product/yara.yar"]
        lock = r["lock"]["sources"]
        self.assertIn("rule keep_me", yar)
        self.assertIn('license = "MIT"', yar)
        self.assertIn('tueri_source_url = "https://github.com/o/one/blob/' + "1" * 40 + '/r.yar"', yar)
        self.assertIn("rule needs_p", yar)
        for gone in ("nc_rule", "needs_ext", "gpl_rule", "copy_of_keep"):
            self.assertNotIn(f"rule {gone} ", yar)
        self.assertIn("not open", lock["one"]["dropped"]["nc_rule"])
        self.assertIn("external", lock["one"]["dropped"]["needs_ext"])
        self.assertIn("not allowed", lock["two"]["dropped"]["gpl_rule"])
        self.assertIn("already in the set", lock["three"]["dropped"]["keep_me"])
        self.assertIn("another name", lock["three"]["dropped"]["copy_of_keep"])
        self.assertEqual(r["dist"]["product/sha256.txt"].count("\n"), 2)  # header + one hash
        self.assertIn("o/one", r["dist"]["NOTICE.md"])

    def test_a_rule_needing_a_dropped_rule_goes_too(self):
        files = {**FILES, "o/one": {"r.yar": b'private rule p { meta: license = "GPL" strings: $a = "EVILSTRING3" condition: $a }\nrule needs_p { strings: $a = "EVILSTRING4" condition: p and $a }'}}
        r = build.build(files_of=lambda repo, commit: files[repo])
        self.assertIn("needs p", r["lock"]["sources"]["one"]["dropped"]["needs_p"])

    def test_each_sast_contribution_is_its_own_rules_file(self):
        import shutil
        import tempfile

        sys.path.insert(0, os.path.dirname(__file__))
        from test_checks import rule_file

        good = "rules:\n  - id: t.eval\n    message: eval\n    severity: ERROR\n    languages: [python]\n    pattern: eval($X)\n"
        rel, text = rule_file("sast", good, "yaml")
        tmp = tempfile.mkdtemp()
        try:
            shutil.copy(os.path.join(build.ROOT, "licenses.json"), tmp)
            os.makedirs(os.path.join(tmp, "contributions", "sast"))
            with open(os.path.join(tmp, rel), "w") as fh:
                fh.write(text)
            with mock.patch.object(build, "ROOT", tmp):
                r = build.build(files_of=lambda repo, commit: FILES[repo])
        finally:
            shutil.rmtree(tmp)
        stem = os.path.splitext(os.path.basename(rel))[0]
        out = r["dist"][f"product/sast/{stem}.yaml"]
        self.assertTrue(out.startswith("# License: MIT"))
        self.assertEqual(out.split("\n", 1)[1], good)  # one YAML document: no header JSON, no ---
        self.assertNotIn("product/sast.yaml", r["dist"])


if __name__ == "__main__":
    unittest.main()
