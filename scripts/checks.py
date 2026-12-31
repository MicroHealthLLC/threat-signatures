"""The checks a contribution must pass before it is merged, and that every
rule in dist/ passes again on each build. They mirror Tueri Core's own
(backend app/threat_signatures.py): a Tueri Core deployment checked the
signature before it opened the pull request, and this repository checks it
again, because a pull request can come from anyone."""

from __future__ import annotations

import hashlib
import json
import re
# noopengrep: mh.opengrep.python.lang.security.use-defused-xml.use-defused-xml — its one use, check_hids, parses inside a <group> element, where XML allows no DOCTYPE, so no entity can be declared (tests/test_checks.py test_hids_refuses_entities); this file is standard library only.
import xml.etree.ElementTree as ET

import purpose
import yara_split

KINDS = {"yara": "yar", "sha256": "json", "hids": "xml", "nids": "rules", "sast": "yaml"}
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
NIDS_LOCAL_SID = 9_000_000
#: What a contribution's provenance may say. Anything else — a host, a path,
#: an address, a project, a person — is refused.
PROVENANCE_KEYS = {"kind", "name", "family", "origin", "confirmed", "ai_confidence", "checks", "references", "date", "license"}
_SHA = re.compile(r"^[0-9a-f]{64}$")
_NIDS_HEAD = re.compile(
    # The protocol is any app-layer keyword the engine knows (http1, http2,
    # quic, krb5, dcerpc, …), not a fixed list: a list goes stale and refuses
    # a rule that is perfectly good.
    r"^(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)\s+[a-z][a-z0-9_.-]*\s+\S+\s+\S+\s+(->|<>|<-)\s+\S+\s+\S+\s+\(",
    re.I,
)
_YARA_STRING = re.compile(r'(?:^|[\s:])\$\w*\s*=\s*(?:"((?:[^"\\]|\\.)*)"|\{([0-9A-Fa-f?\s\[\]\-|()~]+)\})', re.M)
_PRIVATE = re.compile(
    r"\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)\b|[\w.+-]+@[\w-]+\.[\w.]+|/home/|/Users/|C:\\\\Users\\\\",
    re.I,
)

# The licence words Tueri Core's builder reads in a rule's meta
# (agent-go/internal/avdefs/feeds.go LicenseID), so a rule this repository
# keeps is a rule every consumer keeps.
def license_id(text: str) -> str:
    t = (text or "").strip().lower()
    if not t:
        return ""
    if any(w in t for w in ("noncommercial", "non-commercial", "-nc", " nc ", "elastic", "gpl")):
        return ""
    if "detection rule license" in t or t.startswith("drl"):
        return "DRL-1.1"
    if "cc0" in t or "creative commons zero" in t or "public domain" in t:
        return "CC0-1.0"
    if "apache" in t:
        return "Apache-2.0"
    if "bsd-3" in t or "bsd 3" in t:
        return "BSD-3-Clause"
    if "bsd-2" in t or "bsd 2" in t:
        return "BSD-2-Clause"
    if re.search(r"\bmit\b", t):
        return "MIT"
    return ""


def normalise(kind: str, content: str) -> str:
    """As Tueri Core identifies a signature (threat_signatures.normalise)."""
    if kind == "sha256":
        return content.strip().lower()
    lines = [ln.rstrip() for ln in content.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    return "\n".join(lines).strip() + "\n"


def identity(kind: str, content: str) -> str:
    norm = normalise(kind, content)
    return norm if kind == "sha256" else hashlib.sha256(norm.encode()).hexdigest()


def yara_specific(content: str) -> str | None:
    if "hash.sha256(" in content:
        return None
    for text, hexs in _YARA_STRING.findall(content):
        if text and len(text) >= 6:
            return None
        if hexs and len(re.sub(r"[^0-9A-Fa-f]", "", hexs)) // 2 >= 6:
            return None
    return "the rule names no string of 6 or more bytes and no hash: it would match too much"


def check_sha256(value: str) -> str | None:
    v = value.strip().lower()
    if not _SHA.match(v):
        return "not a SHA-256"
    if v == EMPTY_SHA256:
        return "the SHA-256 of an empty file"
    return None


def check_yara(content: str) -> str | None:
    loose = yara_specific(content)
    if loose:
        return loose
    try:
        rules = yara_split.split(content)
    except ValueError as exc:
        return f"not a YARA rule: {exc}"
    if len(rules) != 1:
        return "one rule per signature"
    r = rules[0]
    if r.is_global:
        return "a global rule applies to every other rule; not accepted"
    if re.search(r"^\s*include\s+\"", content, re.M):
        return "include is not accepted"
    if not r.condition.strip():
        return "the rule has no condition"
    # The same bar every source's rule is held to (purpose.py): a
    # contribution has to read as a verdict about a file.
    why = purpose.hunting(r.name, r.meta, r.tags, r.condition)
    if why:
        return why
    return purpose.all_strings_common(content)


def check_nids(content: str) -> str | None:
    line = content.strip()
    if "\n" in line:
        return "one Suricata rule, on one line"
    if not _NIDS_HEAD.match(line) or not line.endswith(")"):
        return "not a Suricata rule: action, protocol, addresses, ports and options"
    if 'msg:"' not in line:
        return "the rule has no msg"
    m = re.search(r"\bsid\s*:\s*(\d+)\s*;", line)
    if not m:
        return "the rule has no sid"
    if int(m.group(1)) < NIDS_LOCAL_SID:
        return f"sid {m.group(1)} is in ET Open's range; a contributed rule uses {NIDS_LOCAL_SID} or more"
    return None


def check_hids(content: str) -> str | None:
    try:
        root = ET.fromstring(f"<group>{content}</group>")
    except ET.ParseError as exc:
        return f"not well-formed XML: {exc}"
    rules = root.findall(".//rule")
    if not rules:
        return "no <rule>"
    for r in rules:
        if not (r.get("id") or "").isdigit() or not (r.get("level") or "").isdigit():
            return "a rule needs a numeric id and level"
        if r.find("description") is None or not (r.find("description").text or "").strip():
            return "a rule needs a description"
        if int(r.get("level") or 0) > 16:
            return "level is 0–16"
    return None


def check_sast(content: str) -> str | None:
    # Standard library only: the structure, by its keys. Opengrep compiles it in
    # the consumers that run it.
    if not re.match(r"^rules\s*:\s*$", content.strip().splitlines()[0] if content.strip() else ""):
        return "an Opengrep file starts with `rules:`"
    for key in ("id", "message", "severity", "languages"):
        if not re.search(rf"^\s*-?\s*{key}\s*:", content, re.M):
            return f"a rule needs `{key}`"
    if not re.search(r"^\s*-?\s*(pattern|patterns|pattern-either|pattern-regex)\s*:", content, re.M):
        return "a rule needs a pattern"
    return None


CHECK = {"sha256": check_sha256, "yara": check_yara, "nids": check_nids, "hids": check_hids, "sast": check_sast}


def split_contribution(kind: str, text: str) -> tuple[dict, str]:
    """(provenance, signature) of a contribution file as Tueri Core writes it
    (threat_signatures.contribution_file)."""
    if kind == "sha256":
        doc = json.loads(text)
        if not isinstance(doc, dict):
            raise ValueError("a hash contribution is a JSON object")
        value = doc.pop("sha256", None)
        if not isinstance(value, str):
            raise ValueError("no sha256")
        return doc, value
    first, _, rest = text.partition("\n")
    marker = "Tueri Threat Signatures contribution. License: MIT. "
    if kind == "hids":
        m = re.match(r"^<!-- (.*) -->$", first)
        head = m.group(1) if m else ""
    else:
        head = re.sub(r"^(//|#)\s?", "", first)
    if not head.startswith(marker):
        raise ValueError("the first line is not a contribution header")
    return json.loads(head[len(marker) :]), rest


def verify(path: str, text: str) -> list[str]:
    """Every reason this file may not be merged; [] when it may."""
    m = re.match(r"^contributions/(yara|sha256|hids|nids|sast)/([0-9a-f]{64})\.(\w+)$", path)
    if not m:
        return [f"{path}: a contribution is contributions/<kind>/<sha256>.<ext>"]
    kind, ident, ext = m.groups()
    if KINDS[kind] != ext:
        return [f"{path}: a {kind} contribution ends .{KINDS[kind]}"]
    if len(text.encode()) > 256 * 1024:
        return [f"{path}: larger than 256 KiB"]
    try:
        prov, content = split_contribution(kind, text)
    except (ValueError, json.JSONDecodeError) as exc:
        return [f"{path}: {exc}"]
    errs: list[str] = []
    extra = set(prov) - PROVENANCE_KEYS
    if extra:
        errs.append(f"{path}: provenance may not carry {', '.join(sorted(extra))}")
    if prov.get("license") != "MIT":
        errs.append(f"{path}: a contribution is MIT")
    if prov.get("kind") != kind:
        errs.append(f"{path}: its kind says {prov.get('kind')!r}")
    if prov.get("confirmed") not in ("person", "ai"):
        errs.append(f"{path}: confirmed is person or ai")
    refs = prov.get("references") or []
    if not isinstance(refs, list) or any(not isinstance(r, str) or not r.startswith("https://") for r in refs):
        errs.append(f"{path}: references are https URLs")
    if _PRIVATE.search(json.dumps(prov)):
        errs.append(f"{path}: the provenance names a private address, a person or a local path")
    if identity(kind, content) != ident:
        errs.append(f"{path}: the file name is not the signature's identity")
    why = CHECK[kind](content)
    if why:
        errs.append(f"{path}: {why}")
    return errs
