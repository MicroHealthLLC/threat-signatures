#!/usr/bin/env python3
"""The SAST corpus: one Opengrep bundle per audience, built from the sources.

`build.py` calls `build_sast()`; nothing here writes a file or fetches
anything. The static-analysis rules are the one corpus of this repository that
is *assembled* rather than merged rule by rule (build.py) or copied whole
(mirror.py): several upstreams, each rule carrying its own licence, written
into one YAML document per bundle.

Inputs (all of them in this repository):
  sources.json `sast`   where each source came from and how its licence is read
  licenses.json         which licence may go in which bundle (scripts/licenses.py)
  overrides.yaml        rules we turn off, re-grade, refine or give an
                        allow-list, each with its reason (a source's
                        `categories` keeps all but security rules out)
  upstream/<src>/       vendored upstream rule files, never edited by hand
  rules/microhealth/    rules MicroHealth writes
  dist/product/sast/    the SAST signatures Tueri Core contributed, built from
                        contributions/sast/ in the same run (source `tueri`)

Outputs, under `dist/sast/microhealth/`:
  <bundle>.yaml   one rules file per bundle, every id rewritten to
                  `mh.<source>.<upstream id>` so a moved upstream file or a
                  renamed folder never changes a finding's identity
  SHA256SUMS      what the shared scan workflow verifies before it scans
  NOTICE.md       the attributions every bundle carries
  licenses/       the full text of every licence a bundle may carry
  engine.json     the engine the bundles were built against

and, in `rules.lock.json` under `sast`, every rule ever shipped: source,
upstream path, licence, content hash, bundles, status. A rule that leaves its
source is kept as `retired`, never dropped, so a consumer can tell "the rule
stopped running" from "the code was fixed" — Tueri Core must not auto-resolve
on the former.

The build fails on: an unclassified licence, a duplicate id, a rule whose
licence is not allowed in a bundle that would contain it, an override with no
reason, an override naming a rule that does not exist, a refinement of a rule
it cannot extend, or a duplicate key in overrides.yaml (YAML keeps only the
last, silently dropping the rest).

PyYAML is required here — a rule file is YAML and a bundle is a YAML document;
the rest of this repository's build is standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import licenses as licences  # noqa: E402

ROOT = HERE.parent
#: Where the built bundles land under dist/. Tueri Core's code scanner and
#: Administration -> Code Scanning -> SAST rules read exactly these paths.
AREA = "sast/microhealth"
BUNDLES = licences.BUNDLES
SKIP_PARTS = {".git", ".github", "stats", "scripts", "qa", "spec", "mappings", "ci", "tests"}

_LICENSE_HEADER = re.compile(r"^#\s*License:\s*(?:License:\s*)?(.+?)\s*$", re.MULTILINE)


class SastError(Exception):
    """Something in the SAST corpus is wrong; nothing is written."""


def load_yaml(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses a mapping with the same key twice."""


def _no_duplicate_keys(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    seen: set = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicate_keys)


def load_config(path: Path) -> dict:
    """One of OUR configuration files: a duplicate key is an error, not a merge."""
    with path.open(encoding="utf-8") as fh:
        return yaml.load(fh, Loader=_StrictLoader) or {}  # noqa: S506 - SafeLoader subclass


# Clauses a refinement may add to an upstream rule's top-level `patterns`.
_REFINE_CLAUSES = {
    "pattern-not", "pattern-not-inside", "pattern-not-regex", "pattern-inside",
    "metavariable-pattern", "metavariable-regex",
}


def refine(rule: dict, spec: dict) -> str | None:
    """Apply one `refine` override to a copy of `rule`. Returns an error or None.

    `add` appends clauses to the rule's top-level `patterns` (a lone `pattern`
    or `pattern-regex` is first wrapped into one), so a refinement can only
    narrow what the rule reports, never replace its logic. `exclude_paths`
    appends to `paths.exclude`.
    """
    add = spec.get("add") or []
    for clause in add:
        if not isinstance(clause, dict) or len(clause) != 1 or next(iter(clause)) not in _REFINE_CLAUSES:
            return f"refine clause {clause!r} is not one of {sorted(_REFINE_CLAUSES)}"
    if add:
        if rule.get("mode") == "taint":
            return "refine cannot add clauses to a taint rule"
        if "patterns" not in rule:
            lone = [k for k in ("pattern", "pattern-regex", "pattern-either") if k in rule]
            if len(lone) != 1:
                return "refine needs a rule with `patterns` or exactly one top-level pattern"
            rule["patterns"] = [{lone[0]: rule.pop(lone[0])}]
        rule["patterns"] = [*rule["patterns"], *add]
    excl = spec.get("exclude_paths") or []
    if excl:
        paths = dict(rule.get("paths") or {})
        paths["exclude"] = [*(paths.get("exclude") or []), *excl]
        rule["paths"] = paths
    if not add and not excl:
        return "refine has neither `add` nor `exclude_paths`"
    return None


def rule_files(base: Path):
    """Every file under `base` whose YAML is a rules document."""
    for path in sorted(base.rglob("*")):
        if path.suffix not in (".yml", ".yaml") or not path.is_file():
            continue
        rel = path.relative_to(base)
        if (
            SKIP_PARTS & set(rel.parts)
            or ".test." in path.name
            or path.name.startswith(".")
            or rel == Path("template.yaml")  # opengrep-rules' authoring template
        ):
            continue
        try:
            doc = load_yaml(path)
        except yaml.YAMLError:
            continue
        if isinstance(doc, dict) and isinstance(doc.get("rules"), list):
            yield path, rel, doc


def rule_docs(files: dict[str, str], under: str):
    """The same, for files this run has just built rather than read from disk
    (the `tueri` source: contributions/sast/ -> dist/product/sast/). `under` is
    the path they will be written to, so the lock names where a rule came from.
    """
    for name in sorted(files):
        if not name.endswith((".yml", ".yaml")):
            continue
        try:
            doc = yaml.safe_load(files[name]) or {}
        except yaml.YAMLError:
            continue
        if isinstance(doc, dict) and isinstance(doc.get("rules"), list):
            yield f"{under}/{name}", Path(name), doc, files[name]


def classify(text: str, header_map: dict[str, str]) -> str | None:
    """The licence key of one rule file, from its `# License:` header."""
    m = _LICENSE_HEADER.search(text)
    if not m:
        return None
    header = m.group(1)
    for pattern, key in header_map.items():
        if re.search(pattern, header):
            return key
    return None


# GitHub code scanning reads `security-severity` as a CVSS-style number and
# refuses the whole SARIF upload when one rule carries a word ("Low"), which
# GitLab's rules do. A word becomes the midpoint of GitHub's band for it; the
# upstream value is kept beside it, so nothing is lost and the grading is
# visible.
_SEVERITY_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "2.0", "info": "0.0"}


def _numeric_security_severity(meta: dict) -> None:
    value = meta.get("security-severity")
    if value is None:
        return
    try:
        float(str(value))
        return
    except ValueError:
        pass
    score = _SEVERITY_SCORE.get(str(value).strip().lower())
    meta["mh_upstream_security_severity"] = value
    if score is None:
        del meta["security-severity"]
    else:
        meta["security-severity"] = score


def allow_entries(overrides: dict, ids, errors: list[str]) -> dict[str, list[dict]]:
    """`overrides.yaml` `allow:` -> {rule id: [entries]}.

    An entry names rules by id, or by a prefix ending in `*`, and the
    `not-regex` a finding is dropped for when its text overlaps a match.
    Every entry must give its reason and match at least one rule.
    """
    by_rule: dict[str, list[dict]] = {}
    for n, entry in enumerate(overrides.get("allow") or []):
        where = f"overrides.yaml: allow[{n}]"
        if not isinstance(entry, dict):
            errors.append(f"{where} is not a mapping")
            continue
        if not str(entry.get("reason") or "").strip():
            errors.append(f"{where} has no reason")
        regex = entry.get("not-regex")
        if not isinstance(regex, str) or not regex.strip():
            errors.append(f"{where} has no not-regex")
            continue
        try:
            re.compile(regex)
        except re.error as exc:
            errors.append(f"{where}: not-regex does not compile ({exc})")
            continue
        names = entry.get("rules")
        if not isinstance(names, list) or not names:
            errors.append(f"{where} names no rules")
            continue
        for name in names:
            name = str(name)
            hits = [i for i in ids if (i.startswith(name[:-1]) if name.endswith("*") else i == name)]
            if not hits:
                errors.append(f"{where}: {name} names no rule")
            for rid in hits:
                by_rule.setdefault(rid, []).append(entry)
    return by_rule


def apply_allow(rule: dict, entries: list[dict]) -> str | None:
    """Add each entry's `pattern-not-regex` to `rule`. Returns an error, or None.

    Only a search-mode rule can be narrowed this way; a taint rule has no
    single place a not-regex belongs, so asking for one is an error.
    """
    if rule.get("mode", "search") != "search":
        return f"{rule['id']}: allow applies to search-mode rules only"
    nots = [{"pattern-not-regex": e["not-regex"]} for e in entries]
    if "patterns" in rule:
        rule["patterns"] = [*rule["patterns"], *nots]
        return None
    for key in ("pattern", "pattern-regex", "pattern-either"):
        if key in rule:
            rule["patterns"] = [{key: rule.pop(key)}, *nots]
            return None
    return f"{rule['id']}: no pattern to narrow"


def rule_hash(rule: dict) -> str:
    return hashlib.sha256(json.dumps(rule, sort_keys=True).encode()).hexdigest()


def collect(sources: dict, header_map: dict[str, str], local: dict[str, dict[str, str]]) -> tuple[list[dict], list[str]]:
    rules: list[dict] = []
    errors: list[str] = []
    for name, src in sources.items():
        if "local" in src:
            # Built in this run (contributions), not read from a directory.
            docs = list(rule_docs(local.get(name) or {}, src["local"]))
        else:
            base = ROOT / src["path"]
            if not base.exists():
                errors.append(f"source {name}: {src['path']} does not exist")
                continue
            docs = [
                (str(path.relative_to(ROOT)), rel, doc, path.read_text(encoding="utf-8"))
                for path, rel, doc in rule_files(base)
            ]
        for where, rel, doc, text in docs:
            if src["license"] == "per-file":
                lic = classify(text, header_map)
                if lic is None:
                    errors.append(f"{where}: license header not recognised")
                    continue
            else:
                lic = src["license"]
            # The registry's own scheme: folders, file stem, rule id.
            prefix = ".".join((*rel.parent.parts, rel.stem)) if src.get("qualify_by_path") else ""
            for rule in doc["rules"]:
                if not isinstance(rule, dict) or "id" not in rule:
                    errors.append(f"{where}: a rule without an id")
                    continue
                upstream_id = str(rule["id"])
                local_id = f"{prefix}.{upstream_id}" if prefix else upstream_id
                category = str((rule.get("metadata") or {}).get("category") or "")
                rules.append(
                    {
                        "category": category,
                        "excluded": (
                            f"category {category or '(none)'}: only "
                            f"{', '.join(src['categories'])} rules are published (sources.json `sast`)"
                        )
                        if src.get("categories") and category not in src["categories"]
                        else None,
                        "id": f"mh.{name}.{local_id}",
                        "source": name,
                        "upstream_id": upstream_id,
                        "path": where,
                        "license": lic,
                        "rule": rule,
                    }
                )
    return rules, errors


def _license_texts() -> dict[str, str]:
    """The full text of every licence a bundle may carry, as it ships."""
    out: dict[str, str] = {}
    for lic in sorted((ROOT / "licenses").glob("*.txt")):
        out[lic.name] = lic.read_text(encoding="utf-8")
    out["MIT.txt"] = (ROOT / "LICENSE").read_text(encoding="utf-8")
    # ... and each upstream LICENSE file as vendored (the Commons Clause and
    # its licensor are only stated there).
    for lic in sorted((ROOT / "upstream").rglob("LICENSE*")):
        name = "upstream-" + "-".join(lic.relative_to(ROOT / "upstream").parts) + ".txt"
        out[name] = lic.read_text(encoding="utf-8")
    return out


def build_sast(*, local: dict[str, dict[str, str]] | None = None, old: dict | None = None) -> tuple[dict[str, str], dict]:
    """The SAST bundles as dist/-relative files, and the ledger of every rule.

    `local` carries the files this run built for a source with `local:` in
    sources.json (`tueri`). `old` is the previous `sast` section of
    rules.lock.json, which is how a rule that left its source stays listed as
    `retired` instead of disappearing.
    """
    doc = json.load(open(ROOT / "sources.json"))["sast"]
    sources = doc["sources"]
    area = doc.get("area", AREA)
    try:
        overrides = load_config(ROOT / "overrides.yaml")
    except yaml.YAMLError as exc:
        raise SastError(str(exc)) from exc
    allowed = {k: set(v.get("bundles") or []) for k, v in licences.table().items()}

    rules, errors = collect(sources, licences.headers(), local or {})
    seen: dict[str, str] = {}
    for r in rules:
        if r["id"] in seen:
            errors.append(f"duplicate id {r['id']}: {seen[r['id']]} and {r['path']}")
        seen[r["id"]] = r["path"]
        if r["license"] not in allowed:
            errors.append(f"{r['path']}: license {r['license']!r} is not in licenses.json")

    disabled = overrides.get("disabled") or {}
    regraded = overrides.get("severity") or {}
    refined = overrides.get("refine") or {}
    unknown = set(overrides) - {"disabled", "severity", "refine", "allow"}
    if unknown:
        errors.append(f"overrides.yaml: unknown section(s) {sorted(unknown)}")
    for rid, spec in refined.items():
        if not str((spec or {}).get("reason", "")).strip():
            errors.append(f"overrides.yaml: refine {rid} has no reason")
        if rid not in seen:
            errors.append(f"overrides.yaml: refine {rid} names no rule")
        if rid in disabled:
            errors.append(f"overrides.yaml: refine {rid} is also disabled")
    for rid, why in disabled.items():
        if not str(why or "").strip():
            errors.append(f"overrides.yaml: disabled {rid} has no reason")
        if rid not in seen:
            errors.append(f"overrides.yaml: disabled {rid} names no rule")
    for rid, spec in regraded.items():
        if not str((spec or {}).get("reason", "")).strip():
            errors.append(f"overrides.yaml: severity {rid} has no reason")
        if rid not in seen:
            errors.append(f"overrides.yaml: severity {rid} names no rule")
    allow = allow_entries(overrides, seen, errors)
    if errors:
        raise SastError("\n".join(errors))

    previous = (old or {}).get("rules") or {}
    lock_rules: dict[str, dict] = {}
    bundles: dict[str, list[dict]] = {b: [] for b in BUNDLES}
    for r in sorted(rules, key=lambda x: x["id"]):
        rule = dict(r["rule"])
        rule["id"] = r["id"]
        if r["id"] in refined:
            why = refine(rule, refined[r["id"]])
            if why:
                raise SastError(f"overrides.yaml: refine {r['id']}: {why}")
        if r["id"] in regraded:
            rule["severity"] = regraded[r["id"]]["to"]
        if r["id"] in allow:
            problem = apply_allow(rule, allow[r["id"]])
            if problem:
                raise SastError(f"overrides.yaml: {problem}")
        meta = dict(rule.get("metadata") or {})
        _numeric_security_severity(meta)
        meta.update({"mh_source": r["source"], "mh_upstream_id": r["upstream_id"], "mh_license": r["license"]})
        rule["metadata"] = meta
        # `id` first, always: a bundle is checked rule by rule by splitting on
        # the `- id:` lines (mirror.validate_opengrep), so a rule that began
        # with another key would be read as part of the rule before it and
        # never checked on its own.
        rule = {"id": rule["id"], **{k: v for k, v in rule.items() if k != "id"}}
        off = r["id"] in disabled or r["excluded"]
        in_bundles = [] if off else sorted(allowed[r["license"]])
        for b in in_bundles:
            bundles[b].append(rule)
        entry = {
            "source": r["source"],
            "upstream_id": r["upstream_id"],
            "path": r["path"],
            "license": r["license"],
            "sha256": rule_hash(rule),
            "bundles": in_bundles,
            "status": "disabled" if r["id"] in disabled else "excluded" if r["excluded"] else "active",
        }
        if r["id"] in refined:
            entry["refined"] = " ".join(str(refined[r["id"]]["reason"]).split())
        if r["id"] in disabled:
            entry["reason"] = disabled[r["id"]]
        elif r["excluded"]:
            entry["reason"] = r["excluded"]
        if r["id"] in allow:
            entry["allow"] = [str(e["reason"]).strip() for e in allow[r["id"]]]
        lock_rules[r["id"]] = entry
    for rid, was in previous.items():
        if rid not in lock_rules:
            lock_rules[rid] = {**was, "status": "retired", "bundles": []}

    pins = {
        name: {k: src[k] for k in ("url", "ref", "commit", "local", "path") if k in src}
        for name, src in sources.items()
    }
    out: dict[str, str] = {}
    for b, items in bundles.items():
        licenses_in = sorted({r["metadata"]["mh_license"] for r in items})
        header = (
            f"# Tueri Threat Signatures SAST bundle `{b}` — built by scripts/sast.py; do not edit.\n"
            f"# {len(items)} rules. Sources: "
            + ", ".join(f"{n}@{p.get('commit', 'local')[:12]}" for n, p in pins.items())
            + f"\n# Licenses of the rules in this bundle: {', '.join(licenses_in)}.\n"
            "# Each rule's own license is its metadata.mh_license.\n"
            "# MODIFIED from the upstream rules (MicroHealth, LLC): each rule's id is\n"
            "# prefixed `mh.<source>.`, metadata.mh_source / mh_upstream_id / mh_license\n"
            "# are added, a word in metadata.security-severity is replaced by a number\n"
            "# (the original kept as mh_upstream_security_severity), and overrides.yaml\n"
            "# is applied: a `refine` entry adds narrowing clauses or path exclusions\n"
            "# to a rule, its reason recorded as the rule's `refined` in rules.lock.json.\n"
            "# Nothing else is changed. The date of each change is the date of the\n"
            "# threat-signatures commit that built this file; the unmodified upstream\n"
            "# files and the build are in\n"
            "# https://github.com/MicroHealthLLC/threat-signatures.\n"
            "# Attributions: NOTICE.md; full license texts: licenses/ (both shipped\n"
            "# beside this file).\n"
        )
        body = yaml.safe_dump({"rules": items}, sort_keys=False, allow_unicode=True, width=1_000_000)
        out[f"{area}/{b}.yaml"] = header + body
    out[f"{area}/NOTICE.md"] = (ROOT / "NOTICE.md").read_text(encoding="utf-8")
    out[f"{area}/engine.json"] = (ROOT / "engine.json").read_text(encoding="utf-8")
    for name, text in _license_texts().items():
        out[f"{area}/licenses/{name}"] = text
    out[f"{area}/SHA256SUMS"] = "".join(
        f"{hashlib.sha256(out[f'{area}/{b}.yaml'].encode()).hexdigest()}  {b}.yaml\n" for b in BUNDLES
    )
    lock = {
        "area": area,
        "sources": pins,
        "bundles": {b: len(items) for b, items in bundles.items()},
        "disabled": sum(1 for e in lock_rules.values() if e["status"] == "disabled"),
        "excluded": sum(1 for e in lock_rules.values() if e["status"] == "excluded"),
        "retired": sum(1 for e in lock_rules.values() if e["status"] == "retired"),
        "rules": dict(sorted(lock_rules.items())),
    }
    return out, lock
