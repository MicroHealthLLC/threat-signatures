"""Split YARA source into rules, read each rule's meta, and put it back
together. Standard library only. It is a splitter, not a compiler: every
consumer compiles what it reads (Tueri Core's builder drops a rule its engine
cannot compile), and this repository's CI only needs to know where a rule
starts and ends, what it is called, what its meta says and what it imports."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Contributions are untrusted, so no two neighbouring parts may match the same
# whitespace: `:\s*([\w\s]+?)\s*\{` took cubic time on a long run of spaces.
# noopengrep: mh.opengrep.python.lang.security.audit.regex-dos.regex_dos — the repeated group is bounded and each repeat starts with a fixed word; tests/test_checks.py times it on 200,000 characters.
_HEAD = re.compile(r"\b((?:(?:private|global)\s+){0,8})rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::([A-Za-z0-9_\s]+))?\{")
_IMPORT = re.compile(r'^\s*import\s+"([^"]+)"', re.M)
_WORD = re.compile(r"[A-Za-z_]+")
_IDENT = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_SECTION = re.compile(r"\b(meta|strings|condition)\s*:")


@dataclass
class Rule:
    name: str
    text: str
    modifiers: set[str] = field(default_factory=set)
    meta: dict[str, str] = field(default_factory=dict)
    imports: set[str] = field(default_factory=set)
    condition: str = ""
    tags: set[str] = field(default_factory=set)

    @property
    def private(self) -> bool:
        return "private" in self.modifiers

    @property
    def is_global(self) -> bool:
        return "global" in self.modifiers


def strip_comments(src: str) -> str:
    """Comments blanked out (kept as spaces so offsets stay), strings and
    regexes (`$a = /.../`, `matches /.../`) left alone."""
    out = []
    i, n = 0, len(src)
    prev = ""  # the last significant character or word
    while i < n:
        c = src[i]
        if c == '"':
            j = i + 1
            while j < n and src[j] != '"' and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i : j + 1])
            i = j + 1
            prev = '"'
        elif src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join(ch if ch == "\n" else " " for ch in src[i:j]))
            i = j
        elif c == "/" and prev in ("=", "matches"):
            j = i + 1
            while j < n and src[j] != "/" and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i : j + 1])
            i = j + 1
            prev = "/"
        else:
            if c.isalpha() or c == "_":
                m = _WORD.match(src, i)
                w = m.group(0) if m else c
                out.append(w)
                i += len(w)
                prev = w
                continue
            if not c.isspace():
                prev = c
            out.append(c)
            i += 1
    return "".join(out)


def _body_end(clean: str, start: int) -> int:
    """Index just past the `}` closing the rule body that opens at `start`."""
    depth, i, n = 0, start, len(clean)
    prev_sig = ""
    while i < n:
        c = clean[i]
        if c == '"':
            j = i + 1
            while j < n and clean[j] != '"':
                j += 2 if clean[j] == "\\" else 1
            i = j + 1
            prev_sig = '"'
            continue
        if c == "/" and prev_sig in ("=", "matches", "("):
            j = i + 1
            while j < n and clean[j] != "/" and clean[j] != "\n":
                j += 2 if clean[j] == "\\" else 1
            i = j + 1
            prev_sig = "/"
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        if not c.isspace():
            if c.isalpha():
                m = _WORD.match(clean, i)
                word = m.group(0) if m else c
                prev_sig = word
                i += len(word)
                continue
            prev_sig = c
        i += 1
    raise ValueError("a rule body is not closed")


def split(src: str) -> list[Rule]:
    clean = strip_comments(src)
    imports = set(_IMPORT.findall(clean))
    rules: list[Rule] = []
    pos = 0
    while True:
        m = _HEAD.search(clean, pos)
        if not m:
            break
        end = _body_end(clean, m.end() - 1)
        text = src[m.start() : end]
        mods = set(m.group(1).split())
        body = clean[m.end() : end - 1]
        rules.append(
            Rule(
                name=m.group(2),
                text=text,
                modifiers=mods,
                meta=_meta(body),
                imports={i for i in imports if re.search(rf"\b{re.escape(i)}\.", body)},
                condition=_section(body, "condition"),
                tags=set((m.group(3) or "").split()),
            )
        )
        pos = end
    return rules


def _mask(text: str) -> str:
    """String literals blanked (same length), so a section word inside one
    is not read as a section."""
    return re.sub(r'"(?:[^"\\\n]|\\.)*"', lambda m: '"' + " " * (len(m.group(0)) - 2) + '"', text)


def _section(body: str, name: str) -> str:
    marks = [(m.group(1), m.start(), m.end()) for m in _SECTION.finditer(_mask(body))]
    for i, (n, _, end) in enumerate(marks):
        if n == name:
            stop = marks[i + 1][1] if i + 1 < len(marks) else len(body)
            return body[end:stop]
    return ""


_META_PAIR = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"((?:[^"\\\n]|\\.)*)"|(-?\d+)|(true|false)\b)')


def _meta(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _META_PAIR.finditer(_section(body, "meta")):
        val = m.group(2) if m.group(2) is not None else (m.group(3) or m.group(4) or "")
        out.setdefault(m.group(1).lower(), val)
    return out


def references(rule: Rule, names: set[str]) -> set[str]:
    """The other rules this rule's condition names."""
    return {w for w in _IDENT.findall(rule.condition) if w in names and w != rule.name}


EXTERNALS = {"filename", "filepath", "extension", "filetype", "owner", "md5", "sha1", "sha256", "id"}


def uses_externals(rule: Rule) -> bool:
    """A rule written for a scanner that defines external variables (THOR,
    LOKI) cannot be evaluated on file content alone."""
    cond = re.sub(r'"(?:[^"\\]|\\.)*"', '""', rule.condition)
    cond = re.sub(r"\b[a-z0-9_]+\.[a-z0-9_.]+", "", cond)  # module members
    return any(re.search(rf"(?<![$#@!.]){w}\b", cond) for w in EXTERNALS)


def add_meta(rule: Rule, pairs: list[tuple[str, str]]) -> str:
    """The rule's text with these meta lines added (after `meta:`, or a new
    meta section)."""
    lines = "".join(f'        {k} = "{_esc(v)}"\n' for k, v in pairs)
    clean = _mask(strip_comments(rule.text))
    m = re.search(r"\bmeta\s*:[ \t]*\n?", clean)
    if m:
        return rule.text[: m.end()] + ("" if rule.text[m.end() - 1] == "\n" else "\n") + lines + rule.text[m.end() :]
    m = re.search(r"\{", clean)
    if not m:
        raise ValueError(f"rule {rule.name} has no body")
    return rule.text[: m.end()] + "\n    meta:\n" + lines + rule.text[m.end() :].lstrip("\n")


def _esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
