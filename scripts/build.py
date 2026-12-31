#!/usr/bin/env python3
"""Build dist/ from the pinned sources, the mirrors and the contributions.

    python3 scripts/build.py            write dist/ and rules.lock.json
    python3 scripts/build.py --check    fail when they differ from what the sources build

Each source is read at its pinned commit (codeload tarball, cached under
.cache/). A YARA rule is kept only when its licence — its own meta `license`
where it names one, else its source's — is in licenses.json; it gets meta
`license` (where it names none), `tueri_source` and `tueri_source_url` (its author meta is kept, as the DRL and
the BSD licences ask), so every consumer can read where it came from. Rules
are deduplicated by name and by body (the first source in sources.json wins),
a rule that needs a rule which was dropped is dropped too, and global rules,
`include`, rules that need a scanner's external variables, hunting rules and
rules every string of which is a word ordinary files contain (purpose.py) are
dropped.
Every dropped rule is in rules.lock.json with its reason.

The mirrored corpora (mirror.py) and the SAST bundles (sast.py) are built in
the same run and land in their own areas of dist/, so one command builds
everything this repository ships and one lock file says what happened to every
rule. Standard library only, except that sast.py needs PyYAML: a SAST rule is
a YAML document."""

from __future__ import annotations

import fnmatch
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import checks  # noqa: E402
import licenses as licences  # noqa: E402
import mirror  # noqa: E402
import purpose  # noqa: E402
import sast  # noqa: E402
import yara_split  # noqa: E402

ROOT = os.path.dirname(HERE)
CACHE = os.path.join(ROOT, ".cache")
YARA_EXT = (".yar", ".yara", ".rule")


def load(name: str) -> dict:
    with open(os.path.join(ROOT, name)) as fh:
        return json.load(fh)


def fetch(repo: str, commit: str) -> dict[str, bytes]:
    """Every file of `repo` at `commit`, path → bytes."""
    os.makedirs(CACHE, exist_ok=True)
    cached = os.path.join(CACHE, f"{repo.replace('/', '_')}-{commit}.tar.gz")
    if not os.path.exists(cached):
        url = f"https://codeload.github.com/{repo}/tar.gz/{commit}"
        req = urllib.request.Request(url, headers={"User-Agent": "threat-signatures-build"})
        # noopengrep: mh.gitlab.python_urlopen_rule-urllib-urlopen, mh.opengrep.python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected — always https://codeload.github.com/; the repository and commit come from sources.json in this repository; a build tool, never a service.
        with urllib.request.urlopen(req, timeout=120) as r:
            data = r.read()
        tmp = cached + ".part"
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, cached)
    out: dict[str, bytes] = {}
    with tarfile.open(cached, "r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile() or m.size > 8 * 1024 * 1024:
                continue
            path = m.name.split("/", 1)[1] if "/" in m.name else m.name
            f = tf.extractfile(m)
            if f:
                out[path] = f.read()
    return out


def matches(path: str, globs: list[str]) -> bool:
    return any(fnmatch.fnmatch(path, g) or (g.endswith("/**") and path.startswith(g[:-2])) for g in globs)


def body_key(rule: yara_split.Rule) -> str:
    """A rule's body without its name, meta and comments: two copies of one
    rule under different names are one rule."""
    clean = yara_split.strip_comments(rule.text)
    body = clean[clean.index("{") :]
    body = re.sub(r"\bmeta\s*:.*?(?=\b(strings|condition)\s*:)", "", body, flags=re.S)
    return hashlib.sha256(re.sub(r"\s+", " ", body).strip().encode()).hexdigest()


def text_of(b: bytes) -> str:
    return b.decode("utf-8", errors="replace")


def have_dist() -> dict[str, bytes]:
    """dist/ as it stands, path -> bytes. A mirror that has not moved is
    reused from here rather than fetched again (mirror.build_mirrors)."""
    out: dict[str, bytes] = {}
    base = os.path.join(ROOT, "dist")
    for dirpath, _dirs, files in os.walk(base):
        for f in files:
            full = os.path.join(dirpath, f)
            rel = os.path.relpath(full, base).replace(os.sep, "/")
            with open(full, "rb") as fh:
                out[rel] = fh.read()
    return out


def old_lock() -> dict:
    p = os.path.join(ROOT, "rules.lock.json")
    try:
        with open(p) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def build(files_of=fetch, *, have=None, old=None) -> dict:
    doc = load("sources.json")
    sources = doc["sources"]
    mirrors = doc.get("mirrors") or {}
    # Only what a product may ship may enter the merged bundle (licenses.json).
    allowed = licences.allowed("product")
    kept: list[dict] = []
    names: set[str] = set()
    bodies: set[str] = set()
    hashes: dict[str, str] = {}
    lock: dict = {"sources": {}, "contributions": {}, "mirrors": {}, "sast": {}}
    licence_texts: dict[str, str] = {}
    excluded = load("exclusions.json")["rules"]

    def take(rules: list[yara_split.Rule], *, source: str, default_license: str, url_of, record: dict) -> None:
        file_names = {r.name for r in rules}
        dropped: dict[str, str] = {}
        candidates = []
        for r in rules:
            own = r.meta.get("license")
            lic = checks.license_id(own) if own else default_license
            why = None
            if own and not lic:
                why = f"its own licence is not open: {own[:80]}"
            elif lic not in allowed:
                why = f"licence {lic or 'unknown'} is not allowed"
            elif r.name in excluded:
                why = f"excluded: {excluded[r.name]}"
            elif r.is_global:
                why = "global rule"
            elif yara_split.uses_externals(r):
                why = "needs a scanner's external variables"
            elif r.name in names:
                why = "a rule of this name is already in the set"
            else:
                # It has to read as a verdict about a file, not as a lead
                # (purpose.py). Everything here is read by every Tueri Core
                # by default, and a match there can quarantine a file.
                refs = bool(yara_split.references(r, file_names))
                why = purpose.hunting(r.name, r.meta, r.tags, r.condition, refs=refs)
                if not why:
                    why = purpose.all_strings_common(r.text)
            if why:
                dropped[r.name] = why
            else:
                candidates.append((r, lic))
        # A rule that needs a dropped rule cannot stand.
        changed = True
        while changed:
            changed = False
            alive = {r.name for r, _ in candidates}
            for r, lic in list(candidates):
                missing = {n for n in yara_split.references(r, file_names) if n not in alive}
                if missing:
                    candidates.remove((r, lic))
                    dropped[r.name] = f"needs {', '.join(sorted(missing))}, which is not kept"
                    changed = True
        for r, lic in candidates:
            key = body_key(r)
            if key in bodies:
                dropped[r.name] = "the same rule is already in the set under another name"
                continue
            bodies.add(key)
            names.add(r.name)
            extra = [("tueri_source", source), ("tueri_source_url", url_of(r))]
            if "license" not in r.meta:
                extra.insert(0, ("license", lic))
            kept.append({"name": r.name, "source": source, "license": lic, "imports": sorted(r.imports), "text": yara_split.add_meta(r, extra)})
            record["kept"] = record.get("kept", 0) + 1
        record.setdefault("dropped", {}).update(dropped)

    for sid, s in sources.items():
        files = files_of(s["repo"], s["commit"])
        lic_file = next((files[p] for p in sorted(files) if "/" not in p and re.match(r"(?i)^(licen[cs]e|copying)(\.(md|txt))?$", p)), None)
        if lic_file is None:
            lic_file = next((files[p] for p in sorted(files) if p.lower() == "readme.md"), b"")
        licence_texts[sid] = f"{s['repo']} at {s['commit']}\n\n" + text_of(lic_file)
        record: dict = {"commit": s["commit"], "license": s["license"], "kept": 0, "dropped": {}, "hashes": 0}
        for path in sorted(files):
            if s["include"].get("yara") and matches(path, s["include"]["yara"]) and path.lower().endswith(YARA_EXT):
                try:
                    rules = yara_split.split(text_of(files[path]))
                except ValueError as exc:
                    record["dropped"][path] = f"file not read: {exc}"
                    continue
                if re.search(r'^\s*include\s+"', text_of(files[path]), re.M):
                    for r in rules:
                        record["dropped"][r.name] = "its file uses include"
                    continue
                url = f"https://github.com/{s['repo']}/blob/{s['commit']}/{path}"
                take(rules, source=sid, default_license=s["license"], url_of=lambda r, u=url: u, record=record)
            if s["include"].get("sha256") and matches(path, s["include"]["sha256"]):
                for line in text_of(files[path]).splitlines():
                    tok = line.strip().split()[0].lower() if line.strip() else ""
                    if not checks.check_sha256(tok) and tok not in hashes:
                        hashes[tok] = f"Tueri.TS.{sid}"
                        record["hashes"] += 1
        lock["sources"][sid] = record

    # Contributions: checked again, MIT.
    contrib: dict[str, list[str]] = {"hids": [], "nids": [], "sast": []}
    # One Opengrep file per SAST contribution: a rules file is one YAML
    # document, and both Opengrep and this repository's own SAST build
    # (sast.py, source `tueri`) read a directory of them.
    contributed_sast: dict[str, str] = {}
    croot = os.path.join(ROOT, "contributions")
    for kind in checks.KINDS:
        d = os.path.join(croot, kind)
        for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if f == ".gitkeep":
                continue
            rel = f"contributions/{kind}/{f}"
            with open(os.path.join(d, f), encoding="utf-8") as fh:
                text = fh.read()
            errs = checks.verify(rel, text)
            if errs:
                lock["contributions"][rel] = {"kept": False, "why": errs}
                continue
            prov, content = checks.split_contribution(kind, text)
            if kind == "sha256":
                h = content.strip().lower()
                hashes.setdefault(h, "Tueri.TS.contrib." + re.sub(r"[^A-Za-z0-9_.-]", "_", prov.get("family") or "malware"))
            elif kind == "yara":
                rec: dict = {}
                take(yara_split.split(content), source="contribution", default_license="MIT", url_of=lambda r, p=rel: f"https://github.com/MicroHealthLLC/threat-signatures/blob/main/{p}", record=rec)
                if rec.get("dropped"):
                    lock["contributions"][rel] = {"kept": False, "why": list(rec["dropped"].values())}
                    continue
            else:
                contrib[kind].append(content.strip() + "\n")
                if kind == "sast":
                    stem = os.path.splitext(f)[0]
                    contributed_sast[f"product/sast/{stem}.yaml"] = "# License: MIT (Tueri Threat Signatures contribution " + rel + ")\n" + content.strip() + "\n"
            lock["contributions"][rel] = {"kept": True}

    imports = sorted({i for k in kept for i in k["imports"]})
    head = (
        "// Tueri Threat Signatures — https://github.com/MicroHealthLLC/threat-signatures\n"
        "// Generated by scripts/build.py; do not edit. Each rule keeps its author and\n"
        "// licence in its meta (license, tueri_source, tueri_source_url); see dist/NOTICE.md.\n"
    )
    yar = head + "".join(f'import "{i}"\n' for i in imports) + "\n" + "\n\n".join(k["text"].strip() for k in kept) + "\n"
    sha = "# Tueri Threat Signatures — SHA-256s of malware (dist/NOTICE.md)\n" + "".join(f"{h} {n}\n" for h, n in sorted(hashes.items()))
    mirror_files, lock["mirrors"] = mirror.build_mirrors(
        mirrors,
        github_fetch=files_of,
        have=have_dist() if have is None else have,
        old=(old_lock() if old is None else old).get("mirrors") or {},
    )
    # The SAST corpus (sast.py): the vendored upstreams, MicroHealth's own
    # rules and the SAST signatures just built from contributions/sast/.
    sast_files, lock["sast"] = sast.build_sast(
        local={"tueri": {os.path.basename(k): v for k, v in contributed_sast.items()}},
        old=(old_lock() if old is None else old).get("sast") or {},
    )
    out = {
        **mirror_files,
        **sast_files,
        "product/yara.yar": yar,
        "product/sha256.txt": sha,
        "product/hids.xml": "<!-- Tueri Threat Signatures HIDS rules (MIT) -->\n<group name=\"tueri-threat-signatures\">\n" + "".join(contrib["hids"]) + "</group>\n",
        "product/nids.rules": "# Tueri Threat Signatures NIDS rules (MIT)\n" + "".join(contrib["nids"]),
        "product/sast/README.md": "# Tueri Threat Signatures SAST rules\n\nOne Opengrep rules file per contribution, MIT. Run them with\n`opengrep scan --config dist/product/sast/`. This repository's own SAST build\ntakes them in as the source `tueri` (ids `mh.tueri.<id>`), so they reach\ndist/sast/microhealth/ in the same run.\n",
        **contributed_sast,
        "NOTICE.md": notice(sources, allowed, mirrors),
        **{f"licenses/{sid}.txt": t for sid, t in licence_texts.items()},
    }
    lock["counts"] = {
        "yara_rules": len(kept),
        "sha256": len(hashes),
        "hids": len(contrib["hids"]),
        "nids": len(contrib["nids"]),
        "sast": len(contrib["sast"]),
        "mirrored": {mid: r["rules"] for mid, r in sorted(lock["mirrors"].items())},
        "sast_bundles": lock["sast"]["bundles"],
    }
    out["SHA256SUMS"] = "".join(f"{hashlib.sha256(v.encode()).hexdigest()}  {k}\n" for k, v in sorted(out.items()))
    return {"dist": out, "lock": lock}


def notice(sources: dict, allowed: dict, mirrors: dict | None = None) -> str:
    lines = [
        "# Notices",
        "",
        "Tueri Threat Signatures redistributes detection content from the sources below, each under its",
        "own licence, unmodified except for the meta lines `license` (where it names none), `tueri_source` and `tueri_source_url` added to",
        "each YARA rule. Each rule keeps its author meta. Signatures contributed by Tueri Core deployments",
        "(contributions/) and this repository's own scripts are MIT (LICENSE).",
        "",
        "Rules under the Detection Rule License (DRL) 1.1 are licensed under that licence:",
        allowed["DRL-1.1"] + ". Its conditions ask that the rule's author attribution be kept,",
        "including in a match where reasonably practicable: the rule's `author` meta is kept for that.",
        "",
        "| Source | Licence | Copyright | Commit |",
        "|---|---|---|---|",
    ]
    for sid, s in sources.items():
        lines.append(f"| [{s['repo']}](https://github.com/{s['repo']}) | [{s['license']}]({allowed.get(s['license'], '')}) | {s['copyright']} | `{s['commit'][:12]}` |")
    lines += ["", "Each source's own licence text (its LICENSE file, or the README that states it) is in dist/licenses/<source>.txt.", ""]
    if mirrors:
        lines += [
            "## Mirrored corpora",
            "",
            "These are whole upstream rulesets, copied file by file into their own area of dist/ with",
            "upstream's own licence files beside them. They are **not** merged with anything and are not",
            "part of dist/product: each keeps exactly the licence it arrived under, and a consumer takes",
            "an area on that licence's terms. Emerging Threats Open is part BSD and part GPLv2 — its own",
            "LICENSE says which sids are which — and OSSEC is GPLv2 throughout.",
            "",
            "| Area | Upstream | Licence | Copyright | Pinned to |",
            "|---|---|---|---|---|",
        ]
        for mid, m in mirrors.items():
            where = f"[{m['repo']}](https://github.com/{m['repo']})" if m["kind"] == "github" else m["url"]
            pin = f"`{m['commit'][:12]}`" if m["kind"] == "github" else f"version {m['version']}, sha256 `{m['sha256'][:12]}`"
            lines.append(f"| `dist/{m['area']}/` | {where} | {m['license']} | {m['copyright']} | {pin} |")
        lines.append("")
    return "\n".join(lines)


def _extra(result: dict) -> list[str]:
    """Files under dist/ the build no longer makes (a withdrawn contribution)."""
    out = []
    base = os.path.join(ROOT, "dist")
    for dirpath, _dirs, files in os.walk(base):
        for f in files:
            rel = os.path.relpath(os.path.join(dirpath, f), base).replace(os.sep, "/")
            if rel not in result["dist"]:
                out.append(rel)
    return sorted(out)


def write(result: dict) -> None:
    for rel in _extra(result):
        os.remove(os.path.join(ROOT, "dist", rel))
    for rel, text in result["dist"].items():
        p = os.path.join(ROOT, "dist", rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", newline="") as fh:
            fh.write(text)
    with open(os.path.join(ROOT, "rules.lock.json"), "w") as fh:
        json.dump(result["lock"], fh, indent=1, sort_keys=True)
        fh.write("\n")


def differs(result: dict) -> list[str]:
    bad = []
    for rel, text in result["dist"].items():
        p = os.path.join(ROOT, "dist", rel)
        if not os.path.exists(p) or open(p, newline="").read() != text:
            bad.append(f"dist/{rel}")
    bad += [f"dist/{rel} is no longer built" for rel in _extra(result)]
    p = os.path.join(ROOT, "rules.lock.json")
    want = json.dumps(result["lock"], indent=1, sort_keys=True) + "\n"
    if not os.path.exists(p) or open(p, newline="").read() != want:
        bad.append("rules.lock.json")
    return bad


def main(argv: list[str]) -> int:
    result = build()
    if "--check" in argv:
        bad = differs(result)
        for b in bad:
            print(f"{b} is not what the sources build: run python3 scripts/build.py and commit")
        return 1 if bad else 0
    write(result)
    c = result["lock"]["counts"]
    mirrored = ", ".join(f"{n} {mid}" for mid, n in c["mirrored"].items())
    print(f"{c['yara_rules']} YARA rules, {c['sha256']} SHA-256s, {c['hids']} HIDS, {c['nids']} NIDS, {c['sast']} SAST")
    print("SAST bundles: " + ", ".join(f"{b} {n}" for b, n in c["sast_bundles"].items()))
    print(f"mirrored: {mirrored}" if mirrored else "mirrored: nothing")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
