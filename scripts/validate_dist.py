#!/usr/bin/env python3
"""Check every rule in dist/ again, from dist/ itself.

    python3 scripts/validate_dist.py

build.py checks a rule when it lands. This checks what is shipped, every
run, whether or not a pin moved — so a rule cannot reach a Tueri Core
deployment because somebody edited dist/ by hand, because a pin moved
without the build running, or because a check was added after the content
was. It is the gate in CI: it reads dist/, runs each corpus's own check over
every rule, and fails naming the file and the reason.

Nothing is fetched and nothing is written. Standard library only."""

from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import checks  # noqa: E402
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


def main(argv: list[str]) -> int:
    bad: list[str] = []
    yara_n = check_product_yara(bad)
    hash_n = check_product_hashes(bad)
    mirrored = check_mirrors(bad)
    for b in bad[:200]:
        print(b)
    if len(bad) > 200:
        print(f"… and {len(bad) - 200} more")
    where = ", ".join(f"{n} {mid}" for mid, n in mirrored.items())
    print(f"checked {yara_n} YARA rules, {hash_n} SHA-256s, {where}")
    if bad:
        print(f"{len(bad)} problem(s) in dist/: nothing ships until each one is fixed or dropped by the build")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
