#!/usr/bin/env python3
"""Check contribution files: `verify_contribution.py <dir> [paths...]`.

<dir> is where the files are; each path is a repository path
(contributions/<kind>/<sha256>.<ext>). With no paths, every file under
<dir>/contributions is checked. The pull-request workflow runs this with the
base branch's copy of the script on the pull request's files read as data:
nothing from the pull request is ever executed."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks  # noqa: E402  (the script's own directory, after sys.path is set)


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    root, paths = argv[0], argv[1:]
    if not paths:
        for dp, _, files in os.walk(os.path.join(root, "contributions")):
            for f in files:
                if f != ".gitkeep":
                    paths.append(os.path.relpath(os.path.join(dp, f), root))
    errs: list[str] = []
    for p in sorted(paths):
        if p.endswith("/.gitkeep"):
            continue
        with open(os.path.join(root, p), encoding="utf-8", errors="strict") as fh:
            errs += checks.verify(p.replace(os.sep, "/"), fh.read())
    for e in errs:
        print(e)
    print(f"{len(paths)} file(s) checked, {len(errs)} problem(s)")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
