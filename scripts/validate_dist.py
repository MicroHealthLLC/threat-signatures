#!/usr/bin/env python3
"""Check every rule in dist/ again, from dist/ itself.

    python3 scripts/validate_dist.py

build.py and sast.py check a rule when it lands. This checks what is shipped, every
run, whether or not a pin moved — so a rule cannot reach a Tueri Core
deployment because somebody edited dist/ by hand, because a pin moved
without the build running, or because a check was added after the content
was. It is the gate in CI: it reads dist/, runs each corpus's own check over
every rule, and fails naming the file and the reason.

Nothing is fetched and nothing is written. Standard library only."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import checks  # noqa: E402
import licenses as licences  # noqa: E402
import mirror  # noqa: E402
import purpose  # noqa: E402
import yara_split  # noqa: E402

ROOT = os.path.dirname(HERE)
DIST = os.path.join(ROOT, "dist")


def read(rel: str) -> str:
    with open(os.path.join(DIST, rel), encoding="utf-8", errors="replace") as fh:
        return fh.read()


def check_product_yara(bad: list[str]) -> int:
    """Every rule of the merged bundle is still a verdict about a file."""
    text = read("product/yara.yar")
    rules = yara_split.split(text)
    names = {r.name for r in rules}
    for r in rules:
        refs = bool(yara_split.references(r, names))
        why = purpose.hunting(r.name, r.meta, r.tags, r.condition, refs=refs) or purpose.all_strings_common(r.text)
        if why:
            bad.append(f"dist/product/yara.yar: {r.name}: {why}")
        if "license" not in r.meta:
            bad.append(f"dist/product/yara.yar: {r.name}: no licence in its meta")
    return len(rules)


def check_product_hashes(bad: list[str]) -> int:
    n = 0
    for line in read("product/sha256.txt").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        why = checks.check_sha256(line.split()[0])
        if why:
            bad.append(f"dist/product/sha256.txt: {line.split()[0][:16]}…: {why}")
        n += 1
    return n


def check_mirrors(bad: list[str]) -> dict[str, int]:
    with open(os.path.join(ROOT, "sources.json")) as fh:
        mirrors = json.load(fh).get("mirrors") or {}
    counts: dict[str, int] = {}
    for mid, m in mirrors.items():
        area = os.path.join(DIST, *m["area"].split("/"))
        validate = mirror.VALIDATORS[m.get("validate", "none")]
        n = 0
        for dirpath, _dirs, files in os.walk(area):
            for f in sorted(files):
                full = os.path.join(dirpath, f)
                rel = os.path.relpath(full, DIST).replace(os.sep, "/")
                inner = rel[len(m["area"]) + 1 :]
                if inner == "MIRROR.json" or mirror._accept(inner, m.get("verbatim", []), []):
                    continue
                with open(full, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                kept, dropped = validate(text)
                for k, why in dropped.items():
                    bad.append(f"dist/{rel}: {k}: {why}")
                if kept.strip() != text.strip():
                    bad.append(f"dist/{rel}: it holds something its check does not keep")
                n += mirror._count(m.get("validate", "none"), text)
        card = os.path.join(area, "MIRROR.json")
        if not os.path.exists(card):
            bad.append(f"dist/{m['area']}/MIRROR.json is missing — an area says where its content came from")
        else:
            with open(card) as fh:
                got = json.load(fh)
            if got.get("pin") != mirror.pin_of(m) or got.get("license") != m["license"]:
                bad.append(f"dist/{m['area']}/MIRROR.json does not match sources.json")
        for lf in m.get("license_files") or []:
            if not os.path.exists(os.path.join(area, *lf.split("/"))):
                # The one thing that must travel with a corpus under someone
                # else's licence. Shipping GPLv2 rules without GPLv2 beside
                # them is the licence breach, not a missing file.
                bad.append(f"dist/{m['area']}/{lf} is missing — a mirror ships with the licence it arrived under")
        if n == 0:
            # Rule 1: nothing read is not a pass.
            bad.append(f"dist/{m['area']}: no rule was read — the mirror is empty or was not built")
        counts[mid] = n
    return counts


# The licence text that must ship beside a bundle carrying this licence.
# A rule travels only with the licence it arrived under: shipping an LGPL or
# Commons Clause rule without its text is the licence breach, not a missing
# file.
LICENSE_TEXTS = {
    "MIT": ["MIT.txt"],
    "Apache-2.0": ["Apache-2.0.txt"],
    "GPL-2.0": ["GPL-2.0-only.txt"],
    "LGPL-2.1": ["LGPL-2.1-only.txt"],
    "LGPL-3.0": ["LGPL-3.0-only.txt"],
    "LGPL-2.1-only+Commons-Clause": ["LGPL-2.1-only.txt", "upstream-opengrep-LICENSE.txt"],
}

_MH_LICENSE = re.compile(r"^\s+mh_license: (\S+)\s*$", re.M)


def check_sast(bad: list[str]) -> dict[str, int]:
    """Every SAST rule in dist/ is still a rule, and still allowed where it is.

    Read from dist/ itself, bundle by bundle, with that bundle's own licence
    set (licenses.json): this is what refuses a copyleft or Commons Clause
    rule in the product bundle — the bundle Tueri Core ships — however it got
    there.
    """
    with open(os.path.join(ROOT, "sources.json")) as fh:
        area = (json.load(fh)["sast"]).get("area", "sast/microhealth")
    counts: dict[str, int] = {}
    sums: dict[str, str] = {}
    for bundle in licences.BUNDLES:
        rel = f"{area}/{bundle}.yaml"
        full = os.path.join(DIST, *rel.split("/"))
        if not os.path.exists(full):
            bad.append(f"dist/{rel} is missing — the bundle was not built")
            counts[bundle] = 0
            continue
        text = read(rel)
        sums[bundle] = hashlib.sha256(text.encode()).hexdigest()
        kept, dropped = mirror.validate_opengrep(text, bundle)
        for k, why in dropped.items():
            bad.append(f"dist/{rel}: {k}: {why}")
        if kept.strip() != text.strip():
            bad.append(f"dist/{rel}: it holds something its check does not keep")
        n = len(mirror._SAST_ID.findall(text))
        if n == 0:
            # Rule 1: nothing read is not a pass.
            bad.append(f"dist/{rel}: no rule was read — the bundle is empty or was not built")
        counts[bundle] = n
        for lic in sorted(set(_MH_LICENSE.findall(text))):
            if lic not in licences.allowed(bundle):
                bad.append(f"dist/{rel}: a rule is licensed {lic}, which this bundle may not carry")
            for name in LICENSE_TEXTS.get(lic, []):
                if not os.path.exists(os.path.join(DIST, *area.split("/"), "licenses", name)):
                    bad.append(f"dist/{area}/licenses/{name} is missing — {lic} ships with its licence text")
    for name in ("NOTICE.md", "engine.json"):
        if not os.path.exists(os.path.join(DIST, *area.split("/"), name)):
            bad.append(f"dist/{area}/{name} is missing")
    want = "".join(f"{sums[b]}  {b}.yaml\n" for b in licences.BUNDLES if b in sums)
    sums_path = os.path.join(DIST, *area.split("/"), "SHA256SUMS")
    if not os.path.exists(sums_path):
        bad.append(f"dist/{area}/SHA256SUMS is missing — it is what a scan verifies before it runs")
    elif read(f"{area}/SHA256SUMS") != want:
        bad.append(f"dist/{area}/SHA256SUMS does not match the bundles beside it")
    return counts


def main(argv: list[str]) -> int:
    bad: list[str] = []
    yara_n = check_product_yara(bad)
    hash_n = check_product_hashes(bad)
    mirrored = check_mirrors(bad)
    sast = check_sast(bad)
    for b in bad[:200]:
        print(b)
    if len(bad) > 200:
        print(f"… and {len(bad) - 200} more")
    where = ", ".join(f"{n} {mid}" for mid, n in mirrored.items())
    sast_where = ", ".join(f"{n} SAST {b}" for b, n in sast.items())
    print(f"checked {yara_n} YARA rules, {hash_n} SHA-256s, {where}, {sast_where}")
    if bad:
        print(f"{len(bad)} problem(s) in dist/: nothing ships until each one is fixed or dropped by the build")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
