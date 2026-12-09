#!/usr/bin/env python3
"""Move every source that is not frozen to its branch's newest commit, and
say what moved: `sync_upstream.py [--summary FILE]`. The upstream workflow
then rebuilds dist/ and opens one pull request, so a reviewer sees each new
commit and what it added or dropped (rules.lock.json) before it is merged.
A source whose repository is archived is frozen and never moves."""

from __future__ import annotations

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
