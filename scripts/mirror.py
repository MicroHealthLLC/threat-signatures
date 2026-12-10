#!/usr/bin/env python3
"""The corpora Tueri Core reads whole, mirrored file by file.

A *source* (build.py) is merged: its YARA rules are taken apart, checked and
written into one `dist/product/yara.yar`, so only the permissive licences of
licenses.json may enter it. A *mirror* is the other shape: a whole upstream
ruleset — Emerging Threats Open for the network IDS, OSSEC and SigmaHQ for
the host IDS — copied **verbatim**, each into its own area of dist/ with its
own upstream licence files beside it. Nothing is merged, nothing is combined
with content under another licence, and no mirror reaches yara.yar or
sha256.txt. That is what lets this repository be the one home for every rule
Tueri Core ships while each corpus keeps the licence it arrived under:
ET Open is part BSD and part GPLv2, and OSSEC is GPLv2 throughout.

Upstream is untrusted data. An archive is read from the tar stream in memory
and never extracted as a tree: only regular files whose names match a strict
pattern are accepted (a link, a device or a path that climbs out is
refused), each file is bounded, and nothing from it is executed or parsed by
anything but the checks below. Standard library only.

Every file is checked before it lands, and a rule that does not read as a
rule is dropped with its reason in rules.lock.json — never passed through
and never silently thinned."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sys
import tarfile
import urllib.request
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import checks  # noqa: E402
import licenses as licences  # noqa: E402

ROOT = os.path.dirname(HERE)
CACHE = os.path.join(ROOT, ".cache")

MAX_ARCHIVE = 96 << 20
MAX_MEMBER = 64 << 20
# A member name upstream may use: no separator games, no absolute path.
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*(/[A-Za-z0-9][A-Za-z0-9_.\-]*)*$")


class MirrorError(Exception):
    pass


def _safe(name: str) -> bool:
    return bool(NAME_RE.match(name)) and ".." not in name.split("/")


def fetch_tarball(url: str, sha256: str) -> dict[str, bytes]:
    """Every regular file of the archive at `url`, path -> bytes.

    The archive is pinned by digest: one that does not match it is refused,
    so a rewritten upstream file never becomes a rule.
    """
    if not url.startswith("https://"):
        raise MirrorError(f"refusing a non-HTTPS URL: {url}")
    os.makedirs(CACHE, exist_ok=True)
    cached = os.path.join(CACHE, f"tar-{sha256}.tar.gz")
    if not os.path.exists(cached):
        req = urllib.request.Request(url, headers={"User-Agent": "threat-signatures-build"})
        # noopengrep: mh.gitlab.python_urlopen_rule-urllib-urlopen, mh.opengrep.python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected — the URL comes from sources.json in this repository and https is enforced just above, so no other handler is reachable; a build tool, never a service.
        with urllib.request.urlopen(req, timeout=300) as r:  # noqa: S310 — https only, checked above
            data = r.read(MAX_ARCHIVE + 1)
        if len(data) > MAX_ARCHIVE:
            raise MirrorError(f"{url}: larger than {MAX_ARCHIVE} bytes")
        got = hashlib.sha256(data).hexdigest()
        if got != sha256:
            raise MirrorError(f"{url}: sha256 {got}, expected {sha256}")
        tmp = cached + ".part"
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, cached)
    with open(cached, "rb") as fh:
        blob = fh.read()
    if hashlib.sha256(blob).hexdigest() != sha256:
        raise MirrorError(f"cached {cached}: digest no longer matches")
    out: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
        for m in tf:
            if not m.isfile() or m.size > MAX_MEMBER:
                continue
            name = m.name[2:] if m.name.startswith("./") else m.name
            if not _safe(name):
                continue
            f = tf.extractfile(m)
            if f:
                out[name] = f.read()
    return out


# ---- what a mirrored file has to be ----------------------------------------

_SID = re.compile(r"\bsid\s*:\s*(\d+)\s*;")

# A rule may quote an adversary's stolen credential as the thing it matches on
# — Emerging Threats' APT29/CloakedUrsa rule carries the campaign's Google
# OAuth refresh token and client secret as content matches. It is detection
# content and nobody's live secret, but a literal of that shape is refused by
# GitHub's push protection on this repository and on every fork of it, so a
# corpus carrying one cannot be published at all. Such a line is dropped, with
# its reason, rather than the whole corpus going unpublished. Patterns are
# deliberately narrow: a shape only a real credential has.
_CREDENTIAL = (
    (re.compile(r"\b1//0[A-Za-z0-9_-]{30,}"), "a Google OAuth refresh token"),
    (re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}"), "a Google OAuth client secret"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "an AWS access key id"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,}"), "a Slack token"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}"), "a GitHub token"),
    # The header alone is not a key: a secret-detection rule's own pattern
    # quotes it, and dropping those would drop the rules that find real keys.
    # Push protection needs the key material, so this asks for it: the header
    # followed by a run of base64, which only a real key has.
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\"']*[A-Za-z0-9+/]{40,}"), "a private key"),
)


def credential_like(text: str) -> str:
    """Why this text cannot be published, or "" when it can."""
    for pat, what in _CREDENTIAL:
        if pat.search(text):
            return f"it quotes {what}, which no repository can publish"
    return ""


def validate_nids(text: str) -> tuple[str, dict[str, str]]:
    """Keep the Suricata rules that read as rules; say why the rest went.

    Checked per rule, so one malformed line never costs a whole category.
    Comments and blank lines are kept as upstream wrote them.
    """
    kept: list[str] = []
    dropped: dict[str, str] = {}
    seen: set[str] = set()
    # A file nothing was dropped from is returned exactly as upstream wrote
    # it, down to its trailing bytes: "copied unmodified" has to be literally
    # true, so a reader can check a mirrored file against upstream's own.
    for raw in text.splitlines():
        line = raw.strip()
        cred = credential_like(raw)
        if cred:
            dropped[_label(line)] = cred
            continue
        if not line or line.startswith("#"):
            kept.append(raw)
            continue
        why = checks.check_nids(line)
        # The local-sid floor is a rule about contributions, not about
        # upstream: ET Open owns the low sids by definition.
        if why and why.endswith(f"uses {checks.NIDS_LOCAL_SID} or more"):
            why = None
        if why:
            dropped[_label(line)] = why
            continue
        sid = _SID.search(line).group(1)
        if sid in seen:
            dropped[_label(line)] = f"sid {sid} is already in this corpus"
            continue
        seen.add(sid)
        kept.append(raw)
    if not dropped:
        return text, {}
    return "\n".join(kept).rstrip("\n") + "\n", dropped


def _label(line: str) -> str:
    m = _SID.search(line)
    if m:
        return f"sid {m.group(1)}"
    return line[:60]


def validate_ossec(text: str) -> tuple[str, dict[str, str]]:
    """OSSEC rule and decoder files are kept whole, and checked by their
    shape rather than by an XML parse: OSSEC's own files are not well-formed
    XML (a <pcre2> body carries raw < and > characters) and its parser reads
    them anyway. So: the file declares rules or decoders, and every <rule>
    opening tag carries a numeric id and level. A file that fails does not
    land."""
    cred = credential_like(text)
    if cred:
        return "", {"file": cred}
    if not _OSSEC_ANY.search(text):
        return "", {"file": "no <rule> and no <decoder>"}
    for attrs in _OSSEC_RULE.findall(text):
        if not _ATTR("id", attrs).isdigit() or not _ATTR("level", attrs).isdigit():
            return "", {"file": f"a rule needs a numeric id and level: <rule {attrs.strip()[:60]}>"}
    return text, {}


_OSSEC_ANY = re.compile(r"<(rule|decoder)\b")
_OSSEC_RULE = re.compile(r"<rule\s+([^>]*?)/?>")


def _ATTR(name: str, attrs: str) -> str:
    m = re.search(rf'\b{name}\s*=\s*"([^"]*)"', attrs)
    return m.group(1) if m else ""


_DECL = re.compile(r"^\s*<\?xml[^>]*\?>", re.S)


def _strip_decl(text: str) -> str:
    return _DECL.sub("", text, count=1)


_SIGMA_UUID = re.compile(r"^id:\s*([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s*(#.*)?$", re.M)


def validate_sigma(text: str) -> tuple[str, dict[str, str]]:
    """A Sigma rule, by its structure. Standard library only, so this is the
    shape of the document and not a YAML parse: the keys Sigma requires, at
    the top level, with an id that is a UUID. The engine that reads them
    (Tueri Core's app/hids/sigma.py) parses them properly."""
    cred = credential_like(text)
    if cred:
        return "", {"file": cred}
    if any(ln.startswith("\t") or re.match(r"^ *\t", ln) for ln in text.splitlines()):
        return "", {"file": "a tab where YAML indents"}
    for key in ("title", "logsource", "detection"):
        if not re.search(rf"^{key}:", text, re.M):
            return "", {"file": f"no `{key}`"}
    if not _SIGMA_UUID.search(text):
        return "", {"file": "no `id` that is a UUID"}
    if not re.search(r"^\s+condition:", text, re.M):
        return "", {"file": "its detection has no `condition`"}
    return text, {}


_SAST_SPLIT = re.compile(r"^(?=- id: )", re.M)
_SAST_ID = re.compile(r"^- id: (\S+)\s*$", re.M)
_SAST_LICENSE = re.compile(r"^\s+mh_license: (\S+)\s*$", re.M)
# What a rule may match on. `match:` is Opengrep's newer form of the same
# thing (one `match` block instead of `patterns`); a rule using it is a rule.
_SAST_PATTERN_KEYS = ("pattern", "patterns", "pattern-either", "pattern-regex", "pattern-sources", "match")
_SAST_SEVERITY = re.compile(r"^  severity: (INFO|WARNING|ERROR)\s*$", re.M)


def _allowed_licenses(bundle: str = "product") -> set[str]:
    """The licences a rule may carry into `bundle`, from licenses.json.

    The same table the merged bundle is held to (scripts/licenses.py). A
    SAST bundle is built from several upstreams at once — GitLab's MIT and
    Apache-2.0 rules, and the LGPL-2.1-with-Commons-Clause Opengrep registry
    — so the licence is read from each rule rather than from the corpus, and
    a rule whose licence `bundle` may not carry is dropped with that reason.
    This is what stops an internal-only rule reaching the product bundle.
    """
    return set(licences.allowed(bundle))


def validate_opengrep(text: str, bundle: str = "product") -> tuple[str, dict[str, str]]:
    """Keep the Opengrep rules that read as rules; say why the rest went.

    A built SAST bundle is one YAML document: a comment header, `rules:`,
    then one top-level `- id:` item per rule, as the builder's YAML writer
    emits them. It is split on those lines and checked rule by rule, so one
    malformed rule never costs the whole bundle — and, like the other
    corpora, a bundle nothing was dropped from is returned exactly as
    upstream wrote it.

    Standard library only, so this is the shape of the document and not a
    YAML parse: the keys Opengrep requires of every rule, each rule's own
    licence, and no duplicate id. The engine that runs them (Opengrep in
    Tueri Core's code scanner) parses them properly.
    """
    parts = _SAST_SPLIT.split(text)
    header, blocks = parts[0], parts[1:]
    if not blocks:
        return "", {"file": "no rule: nothing in it begins `- id:`"}
    if not re.search(r"^rules:\s*$", header, re.M):
        return "", {"file": "no top-level `rules:`"}
    # Every top-level item has to start its own block, or a rule hides inside
    # the one before it and is never checked (rule 1: unread is not a pass).
    items = len(re.findall(r"^- ", text, re.M))
    if items != len(blocks):
        return "", {"file": f"{items - len(blocks)} rule(s) do not begin `- id:`, so they cannot be checked one by one"}
    allowed = _allowed_licenses(bundle)
    kept: list[str] = []
    dropped: dict[str, str] = {}
    seen: set[str] = set()
    for block in blocks:
        m = _SAST_ID.match(block)
        rid = m.group(1) if m else block.splitlines()[0][:60]
        why = _sast_problem(block, m, allowed, seen)
        if why:
            dropped[rid] = why
            continue
        seen.add(rid)
        kept.append(block)
    if not dropped:
        return text, {}
    return header + "".join(kept), dropped


def _sast_problem(block: str, m: re.Match[str] | None, allowed: set[str], seen: set[str]) -> str:
    if m is None:
        return "its first line is not `- id: <id>`"
    cred = credential_like(block)
    if cred:
        return cred
    rid = m.group(1)
    if rid in seen:
        return f"the id {rid} is already in this corpus"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", rid):
        return "its id is not a plain rule id"
    if any(ln.startswith("\t") or re.match(r"^ *\t", ln) for ln in block.splitlines()):
        return "a tab where YAML indents"
    for key in ("message", "languages"):
        if not re.search(rf"^  {key}:", block, re.M):
            return f"no `{key}`"
    if not _SAST_SEVERITY.search(block):
        return "no `severity` of INFO, WARNING or ERROR"
    if not any(re.search(rf"^  {re.escape(k)}:", block, re.M) for k in _SAST_PATTERN_KEYS):
        return "nothing to match on: no pattern, patterns, pattern-either, pattern-regex, pattern-sources or match"
    lic = _SAST_LICENSE.search(block)
    if not lic:
        # Rule 1: a rule that names no licence has not been cleared, which
        # is not the same as being clear. It does not travel.
        return "no `mh_license` in its metadata — it does not say what it may be redistributed under"
    if lic.group(1) not in allowed:
        return f"its licence {lic.group(1)} is not one licenses.json allows into this bundle"
    return ""


VALIDATORS = {"nids": validate_nids, "ossec": validate_ossec, "sigma": validate_sigma, "opengrep": validate_opengrep, "none": lambda t: (t, {})}


# ---- assembling a mirror ----------------------------------------------------


def _accept(path: str, include: list[str], exclude: list[str]) -> bool:
    import fnmatch

    if any(fnmatch.fnmatch(path, g) for g in exclude):
        return False
    return any(fnmatch.fnmatch(path, g) or (g.endswith("/**") and path.startswith(g[:-2])) for g in include)


def pin_of(m: dict) -> str:
    """What this mirror is pinned to: the commit, or the archive's digest."""
    return m.get("commit") or m.get("sha256") or ""


def build_mirrors(mirrors: dict, *, github_fetch, have: dict[str, bytes], old: dict) -> tuple[dict[str, str], dict]:
    """dist/ files for every mirror, and the ledger of what was kept and dropped.

    A mirror whose pin has not moved and whose files on disk still have the
    digests the ledger recorded is reused as it stands: upstream archives
    that are overwritten in place (Emerging Threats publishes daily over one
    URL) are then never re-fetched to prove what is already pinned. A pin
    that moved, or a file whose digest no longer matches, is fetched again.
    """
    out: dict[str, str] = {}
    lock: dict = {}
    for mid, m in mirrors.items():
        area = m["area"]
        prev = (old or {}).get(mid) or {}
        files_rec: dict[str, str] = prev.get("files") or {}
        unchanged = bool(files_rec) and prev.get("pin") == pin_of(m)
        if unchanged:
            for rel, digest in files_rec.items():
                blob = have.get(f"{area}/{rel}")
                if blob is None or hashlib.sha256(blob).hexdigest() != digest:
                    unchanged = False
                    break
        if unchanged:
            for rel in files_rec:
                out[f"{area}/{rel}"] = have[f"{area}/{rel}"].decode("utf-8", errors="replace")
            lock[mid] = prev
            continue

        if m["kind"] == "tarball":
            files = fetch_tarball(m["url"], m["sha256"])
        elif m["kind"] == "github":
            files = github_fetch(m["repo"], m["commit"])
        else:
            raise MirrorError(f"{mid}: unknown kind {m['kind']!r}")

        rename = m.get("rename") or []
        validate = VALIDATORS[m.get("validate", "none")]
        record: dict = {"pin": pin_of(m), "license": m["license"], "kept": 0, "rules": 0, "dropped": {}, "files": {}}
        for path in sorted(files):
            if not _accept(path, m["include"], m.get("exclude", [])):
                continue
            rel = path
            for pre, to in rename:
                if rel.startswith(pre):
                    rel = to + rel[len(pre) :]
                    break
            text = files[path].decode("utf-8", errors="replace")
            # `verbatim` names the files that are not rules — a licence, a
            # classification table, upstream's own config — matched on the
            # path as it lands, so validate_dist.py reads the same list.
            verbatim = _accept(rel, m.get("verbatim", []), [])
            if verbatim:
                kept_text, dropped = text, {}
            else:
                kept_text, dropped = validate(text)
            for k, why in dropped.items():
                record["dropped"][f"{rel}: {k}"] = why
            if not kept_text.strip():
                continue
            out[f"{area}/{rel}"] = kept_text
            record["files"][rel] = hashlib.sha256(kept_text.encode()).hexdigest()
            record["kept"] += 1
            if not verbatim:
                record["rules"] += _count(m.get("validate", "none"), kept_text)
        # Every area says where its content really came from, so a consumer
        # can attribute a rule to its author's repository at its author's
        # commit — which the DRL and the BSD licences ask for — rather than
        # to this repository, and can check the pin without reading
        # sources.json.
        card = {
            "mirror": mid,
            "upstream": m.get("repo") or m.get("url"),
            "pin": pin_of(m),
            "version": m.get("version"),
            "license": m["license"],
            "copyright": m["copyright"],
            "note": m["note"],
        }
        out[f"{area}/MIRROR.json"] = json.dumps({k: v for k, v in card.items() if v is not None}, indent=1) + "\n"
        record["files"]["MIRROR.json"] = hashlib.sha256(out[f"{area}/MIRROR.json"].encode()).hexdigest()
        lock[mid] = record
    return out, lock


def _count(kind: str, text: str) -> int:
    if kind == "nids":
        return sum(1 for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#"))
    if kind == "ossec":
        return len(re.findall(r"<rule\b", text))
    if kind == "sigma":
        return 1
    if kind == "opengrep":
        return len(_SAST_ID.findall(text))
    return 0
