#!/usr/bin/env python3
"""Move every upstream this repository reads to its newest version, and say
what moved.

    sync_upstream.py [--summary FILE]            the signature sources and mirrors
    sync_upstream.py sast <source> [--ref REF]   one SAST upstream, vendored

The first form moves pins only (`sources.json`); the build fetches each source
at its pin. The second VENDORS a SAST upstream — it copies its rule files and
its licences into `upstream/<source>/`, because the SAST bundles are built from
files in this repository and a reviewer reads the rules themselves in the pull
request. Upstream files are never edited here or by hand: turn a rule off or
re-grade it in `overrides.yaml`, or copy it into `rules/microhealth/`. The upstream workflow
then rebuilds dist/ and opens one pull request, so a reviewer sees each new
commit and what it added or dropped (rules.lock.json) before it is merged.
A source whose repository is archived is frozen and never moves. A mirror
(scripts/mirror.py) moves the same way: a GitHub mirror by commit, and an
archive mirror — Emerging Threats publishes daily over one URL — by its
published version, with the archive fetched once to record its sha256, so
the pin is always a digest somebody can check."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def api(path: str) -> dict:
    req = urllib.request.Request(f"https://api.github.com{path}", headers={"Accept": "application/vnd.github+json", "User-Agent": "threat-signatures-sync"})
    tok = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if tok:
        req.add_header("Authorization", f"Bearer {tok}")
    # noopengrep: mh.gitlab.python_urlopen_rule-urllib-urlopen, mh.opengrep.python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected — always https://api.github.com/; the path is built from sources.json in this repository; a sync tool run by the upstream workflow, never by a service.
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def get(url: str, limit: int = 96 << 20) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"refusing a non-HTTPS URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "threat-signatures-sync"})
    # noopengrep: mh.gitlab.python_urlopen_rule-urllib-urlopen, mh.opengrep.python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected — the URL comes from sources.json in this repository and https is enforced just above; a sync tool run by the upstream workflow, never by a service.
    with urllib.request.urlopen(req, timeout=300) as r:  # noqa: S310 — https only, checked above
        return r.read(limit)


def sync_mirrors(doc: dict) -> list[str]:
    moved = []
    for mid, m in (doc.get("mirrors") or {}).items():
        if m.get("frozen"):
            continue
        if m["kind"] == "github":
            info = api(f"/repos/{m['repo']}")
            if info.get("archived"):
                continue
            sha = api(f"/repos/{m['repo']}/commits/{m['branch']}")["sha"]
            if sha != m["commit"]:
                moved.append(f"- **{mid}** (mirror, {m['repo']}): [{m['commit'][:12]} → {sha[:12]}](https://github.com/{m['repo']}/compare/{m['commit']}...{sha})")
                m["commit"] = sha
        elif m["kind"] == "tarball":
            version = get(m["version_url"], 64).decode().strip()
            if version == m["version"]:
                continue
            digest = hashlib.sha256(get(m["url"])).hexdigest()
            moved.append(f"- **{mid}** (mirror, {m['url']}): version {m['version']} → {version}, archive sha256 `{digest}`")
            m["version"], m["sha256"] = version, digest
    return moved


# ---- the SAST upstreams, vendored ------------------------------------------

_SEMVER = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")


def git(*args: str, cwd: str | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def newest_tag(url: str) -> str:
    tags = []
    for line in git("ls-remote", "--tags", "--refs", url).splitlines():
        name = line.split("refs/tags/", 1)[-1]
        m = _SEMVER.match(name)
        if m:
            tags.append((tuple(int(x) for x in m.groups()), name))
    if not tags:
        raise SystemExit(f"no vX.Y.Z tags at {url}")
    return max(tags)[1]


def sync_sast(argv: list[str]) -> int:
    """Vendor one SAST upstream at a ref and rebuild."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import build as build_all  # noqa: PLC0415  (sibling script, not a package)
    import licenses as licences  # noqa: PLC0415
    import sast  # noqa: PLC0415

    if not argv or argv[0].startswith("-"):
        raise SystemExit("usage: sync_upstream.py sast <source> [--ref REF] [--summary FILE]")
    name, rest = argv[0], argv[1:]
    ref_arg = rest[rest.index("--ref") + 1] if "--ref" in rest else None
    summary = rest[rest.index("--summary") + 1] if "--summary" in rest else None

    path = os.path.join(ROOT, "sources.json")
    doc = json.load(open(path))
    src = (doc["sast"]["sources"] or {}).get(name)
    if not src:
        raise SystemExit(f"{name!r} is not a SAST source in sources.json")
    if "url" not in src:
        raise SystemExit(f"{name} is built in this repository ({src.get('local') or src.get('path')}); there is nothing to sync")
    if src.get("track") == "frozen" and not ref_arg:
        raise SystemExit(f"{name} is frozen; pass --ref to re-import it deliberately")
    if src.get("track") == "branch":
        ref = ref_arg or src["ref"]
        head = git("ls-remote", "--heads", src["url"], ref).split()
        if not head:
            raise SystemExit(f"{src['url']} has no branch {ref}")
        if head[0] == src.get("commit") and not ref_arg:
            print(f"{name} is already at {ref} {head[0]}.")
            return 0
    else:
        ref = ref_arg or newest_tag(src["url"])
        if ref == src.get("ref") and not ref_arg:
            print(f"{name} is already at {ref}.")
            return 0

    before = (build_all.old_lock().get("sast") or {}).get("rules") or {}
    dest = Path(ROOT) / src["path"]
    header_map = licences.headers()
    no_vendor = licences.never_vendored()
    with tempfile.TemporaryDirectory() as tmp:
        clone = Path(tmp) / "src"
        git("clone", "--quiet", "--depth", "1", "--branch", ref, src["url"], str(clone))
        commit = git("rev-parse", "HEAD", cwd=str(clone))
        if dest.exists():
            shutil.rmtree(dest)
        dest.mkdir(parents=True)
        include = src.get("include") or ["."]
        for top in include:
            for file_path, _rel, _doc in sast.rule_files(clone / top):
                if src["license"] == "per-file":
                    lic = sast.classify(file_path.read_text(encoding="utf-8"), header_map)
                    if lic in no_vendor:
                        continue  # not ours to redistribute (licenses.json says why)
                target = dest / file_path.relative_to(clone)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(file_path, target)
        roots = [clone] + [clone / top for top in include if top != "."]
        found = {f for r in roots for f in r.glob("LICENSE*")}
        found |= {f for top in include for f in (clone / top).rglob("LICENSE*")}
        for lic_file in sorted(found):
            if sast.SKIP_PARTS & set(lic_file.relative_to(clone).parts):
                continue
            target = dest / lic_file.relative_to(clone)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(lic_file, target)
    src["ref"], src["commit"] = ref, commit
    with open(path, "w") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    build_all.write(build_all.build())

    after = (build_all.old_lock().get("sast") or {}).get("rules") or {}
    added = sorted(k for k in after if k not in before)
    retired = sorted(k for k, v in after.items() if v["status"] == "retired" and before.get(k, {}).get("status") != "retired")
    changed = sorted(k for k in after if k in before and after[k]["sha256"] != before[k]["sha256"] and after[k]["status"] != "retired")
    relicensed = sorted(k for k in after if k in before and after[k]["license"] != before[k].get("license"))
    counts = json.load(open(os.path.join(ROOT, "rules.lock.json")))["sast"]["bundles"]
    lines = [
        f"## SAST {name}: {ref_arg or src.get('ref')} \u2192 {ref}",
        "",
        f"Upstream commit `{commit}`. Bundles: " + ", ".join(f"{b} {n}" for b, n in counts.items()),
        "",
        f"- added: {len(added)}",
        f"- changed: {len(changed)}",
        f"- retired (left upstream; kept in the lock, out of every bundle): {len(retired)}",
        f"- license changed: {len(relicensed)}",
        "",
    ]
    for title, ids in (("Added", added), ("Changed", changed), ("Retired", retired), ("License changed", relicensed)):
        if ids:
            lines += [f"<details><summary>{title} ({len(ids)})</summary>", ""]
            lines += [f"- `{i}` ({after[i]['license']})" for i in ids]
            lines += ["", "</details>", ""]
    text = "\n".join(lines)
    if summary:
        open(summary, "w").write(text + "\n")
    print(text)
    return 0


def main(argv: list[str]) -> int:
    if argv and argv[0] == "sast":
        return sync_sast(argv[1:])
    path = os.path.join(ROOT, "sources.json")
    doc = json.load(open(path))
    moved = []
    for sid, s in doc["sources"].items():
        info = api(f"/repos/{s['repo']}")
        if info.get("archived"):
            continue
        sha = api(f"/repos/{s['repo']}/commits/{s['branch']}")["sha"]
        if sha != s["commit"]:
            moved.append(f"- **{sid}** ({s['repo']}): [{s['commit'][:12]} → {sha[:12]}](https://github.com/{s['repo']}/compare/{s['commit']}...{sha})")
            s["commit"] = sha
    moved += sync_mirrors(doc)
    with open(path, "w") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    body = "Upstream sources moved:\n\n" + "\n".join(moved) if moved else "No source moved."
    if "--summary" in argv:
        open(argv[argv.index("--summary") + 1], "w").write(body + "\n")
    print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
