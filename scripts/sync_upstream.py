#!/usr/bin/env python3
"""Move every source and mirror that is not frozen to its newest upstream, and
say what moved: `sync_upstream.py [--summary FILE]`. The upstream workflow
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
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def api(path: str) -> dict:
    req = urllib.request.Request(f"https://api.github.com{path}", headers={"Accept": "application/vnd.github+json", "User-Agent": "threat-signatures-sync"})
    tok = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if tok:
        req.add_header("Authorization", f"Bearer {tok}")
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


def main(argv: list[str]) -> int:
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
