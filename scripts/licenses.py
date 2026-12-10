#!/usr/bin/env python3
"""Which licence may go in which bundle — the one answer, from licenses.json.

Two builds ask it: the merged YARA bundle (`build.py`, which may carry only
what `product` allows) and the SAST bundles (`sast.py`, which builds one file
per bundle). Asking it in one place is what stops a copyleft or Commons Clause
rule reaching a product bundle through whichever build happens to carry it.

Standard library only."""

from __future__ import annotations

import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: Every bundle a rule may enter, in the order a reader should think of them.
BUNDLES = ("internal", "product")


def load() -> dict:
    with open(os.path.join(ROOT, "licenses.json")) as fh:
        return json.load(fh)


def table() -> dict[str, dict]:
    return load()["licenses"]


def bundles_of(key: str) -> list[str]:
    """The bundles a licence may enter. An unknown licence enters none —
    "not classified" is never the same as "allowed" (rule 1)."""
    return list((table().get(key) or {}).get("bundles") or [])


def allowed(bundle: str = "product") -> dict[str, str]:
    """Licence key → its URL, for every licence `bundle` may carry."""
    return {k: v.get("url", "") for k, v in table().items() if bundle in (v.get("bundles") or [])}


def url(key: str) -> str:
    return (table().get(key) or {}).get("url", "")


def headers() -> dict[str, str]:
    """`# License:` header pattern → licence key."""
    return load()["headers"]


def never_vendored() -> set[str]:
    """Licences whose files are not copied into this repository at all."""
    return {k for k, v in table().items() if v.get("vendor") is False}
