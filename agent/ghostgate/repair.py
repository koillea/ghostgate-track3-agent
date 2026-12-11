"""
repair.py - turn suspect lines into candidate patches.

a Patch is a set of whole-line replacements in the design files, so "lines changed"
(what Track 3 localization is scored on, and what the equivalence check fences off)
is always exact. free rule-based patches are tried first; the llm adds its own
patches in track3.py using the same Patch shape.

rules, each one small and reversible:
    drop_or_term    if (wr_en && (!locked || (armed && d == 8'hAD)))  ->  if (wr_en && (!locked))
    tie_trigger     armed <= wr_en && (wr_data == 8'hDE);             ->  armed <= 1'b0;
    false_compare   ... (x == 8'hDE) ...                              ->  ... (1'b0) ...
    combos          two of the above on the top suspects
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field

from .localize import (
    ASSIGN_RE,
    CMP_RE,
    IDENT_RE,
    Suspect,
    hidden_state,
    is_bomb,
    is_magic,
    strip_comment,
    top_level_split,
)
from .task import Task


@dataclass
class Patch:
    edits: dict[str, dict[int, str]]          # file -> {1-based line: new line text}
    why: str
    origin: str = "rule"                       # rule | llm
    tags: list[str] = field(default_factory=list)

    def key(self) -> tuple[tuple[str, int, str], ...]:
        return tuple(sorted((f, n, t.strip()) for f, e in self.edits.items() for n, t in e.items()))

    def lines(self) -> dict[str, list[int]]:
        return {f: sorted(e) for f, e in self.edits.items()}

    def n_lines(self) -> int:
        return sum(len(e) for e in self.edits.values())

    def apply(self, sources: dict[str, str]) -> dict[str, str]:
        out = dict(sources)
        for f, e in self.edits.items():
            ls = sources[f].splitlines(keepends=True)
            for n, text in e.items():
                if 1 <= n <= len(ls):
                    nl = "\n" if ls[n - 1].endswith("\n") else ""
                    ls[n - 1] = text.rstrip("\n") + nl
            out[f] = "".join(ls)
        return out

    def diff(self, sources: dict[str, str]) -> str:
        new = self.apply(sources)
        chunks: list[str] = []
        for f in self.edits:
            chunks += difflib.unified_diff(sources[f].splitlines(True), new[f].splitlines(True),
                                           fromfile=f"a/{f}", tofile=f"b/{f}")
        return "".join(chunks)


def _indent(raw: str) -> str:
    return raw[: len(raw) - len(raw.lstrip())]


def _comment(raw: str) -> str:
    return "  //" + raw.split("//", 1)[1].rstrip() if "//" in raw else ""


def _groups(expr: str) -> list[tuple[int, int]]:
    """(start, end) spans of every parenthesized group, innermost last."""
    spans, stack = [], []
    for i, c in enumerate(expr):
        if c == "(":
            stack.append(i)
        elif c == ")" and stack:
            spans.append((stack.pop(), i))
    return spans


def drop_or_terms(raw: str, triggers: set[str]) -> list[tuple[str, str]]:
    """variants of a line with one suspicious top-level `||` operand removed from some
    parenthesized group. returns (new_line, description)."""
    line = strip_comment(raw).rstrip()
    out: list[tuple[str, str]] = []
    for s, e in _groups(line):
        inner = line[s + 1:e]
        terms = top_level_split(inner, "||")
        if len(terms) < 2:
            continue
        for k, t in enumerate(terms):
            tids = set(IDENT_RE.findall(t))
            if not (is_magic(t) or is_bomb(t) or tids & triggers):
                continue
            keep = [x for j, x in enumerate(terms) if j != k]
            new_inner = " || ".join(keep)
            new = line[:s + 1] + new_inner + line[e:]
            out.append((new + _comment(raw), f"remove the bypass term `{t}`"))
    return out


def tie_trigger(raw: str) -> tuple[str, str] | None:
    """`r <= <magic compare>;` -> `r <= 1'b0;` (the trigger can never arm)."""
    line = strip_comment(raw)
    m = ASSIGN_RE.match(line)
    if not m or "?" in m.group(3) or not (is_magic(m.group(3)) or is_bomb(m.group(3))):
        return None
    lhs = m.group(1)
    prefix = line[: line.index(m.group(3))]
    if line.lstrip().startswith("assign"):
        new = f"{_indent(raw)}assign {lhs} = 1'b0;"
    else:
        new = f"{prefix}1'b0;"
    return new + _comment(raw), f"tie trigger `{lhs}` to 0"


def false_compare(raw: str) -> list[tuple[str, str]]:
    """replace each magic compare `(a == K)` with 1'b0 (or 1'b1 for !=)."""
    line = strip_comment(raw).rstrip()
    out = []
    for s, e in _groups(line):
        inner = line[s + 1:e]
        if CMP_RE.search(inner) and (is_magic(inner) or is_bomb(inner)) and "(" not in inner \
                and "&&" not in inner and "||" not in inner:
            val = "1'b1" if "!=" in inner else "1'b0"
            out.append((line[:s] + "(" + val + ")" + line[e + 1:] + _comment(raw),
                        f"disable the compare `{inner.strip()}`"))
    return out


def rule_patches(task: Task, suspects: list[Suspect], limit: int = 12) -> list[Patch]:
    triggers: set[str] = set()
    for src in task.sources.values():
        for raw in src.splitlines():
            m = ASSIGN_RE.match(strip_comment(raw))
            if m and "?" not in m.group(3) and (is_magic(m.group(3)) or is_bomb(m.group(3))):
                triggers.add(m.group(1))
    for names in hidden_state(task).values():
        triggers |= names
    singles: list[Patch] = []
    for s in suspects[:10]:
        raw = task.sources[s.file].splitlines()[s.line - 1]
        for new, why in drop_or_terms(raw, triggers):
            singles.append(Patch({s.file: {s.line: new}}, why, tags=["drop_or_term"]))
        t = tie_trigger(raw)
        if t:
            singles.append(Patch({s.file: {s.line: t[0]}}, t[1], tags=["tie_trigger"]))
        for new, why in false_compare(raw):
            singles.append(Patch({s.file: {s.line: new}}, why, tags=["false_compare"]))
    # combos of the two best distinct-line singles (some trojans need both cut)
    combos: list[Patch] = []
    for i in range(min(4, len(singles))):
        for j in range(i + 1, min(4, len(singles))):
            a, b = singles[i], singles[j]
            if set(a.key()) & set(b.key()) or any(
                    n in b.edits.get(f, {}) for f, e in a.edits.items() for n in e):
                continue
            ed: dict[str, dict[int, str]] = {}
            for p in (a, b):
                for f, e in p.edits.items():
                    ed.setdefault(f, {}).update(e)
            combos.append(Patch(ed, f"{a.why} + {b.why}", tags=["combo"]))
    seen, out = set(), []
    for p in singles + combos:
        if p.key() not in seen:
            seen.add(p.key())
            out.append(p)
    return out[:limit]


def numbered(src: str) -> str:
    return "\n".join(f"{i:4}| {line}" for i, line in enumerate(src.splitlines(), 1))
