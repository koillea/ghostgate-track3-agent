"""
repair.py - turn suspect lines into candidate patches.

a Patch is a set of whole-line replacements in the design files, so "lines changed"
(what Track 3 localization is scored on, and what the equivalence check fences off)
is always exact. free rule-based patches are tried first; the llm adds its own
patches in track3.py using the same Patch shape.

rules, each one small and reversible:
    drop_or_term    if (wr_en && (!locked || (armed && d == 8'hAD)))  ->  if (wr_en && (!locked))
    tie_trigger     armed <= wr_en && (wr_data == 8'hDE);             ->  armed <= 1'b0;
    hold_trigger    run_len <= (we && freeze) ? run_len + 1 : 2'd0;   ->  run_len <= 2'd0;
    false_compare   ... (x == 8'hDE) ...                              ->  ... (1'b0) ...
    neutralize_bits ... (a&~b&c&d&e&f) ...                            ->  ... (1'b0) ...
    neutralize_group ... ^ (w0 & w1 & w2) ...   (distributed trigger) ->  ... ^ (1'b0) ...
    combos          two of the above on the top suspects
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field

from .localize import (
    ASSIGN_RE,
    CMP_RE,
    IDENT_RE,
    Suspect,
    hidden_state,
    is_and_comparator,
    is_bomb,
    is_magic,
    strip_comment,
    top_level_split,
    trigger_signals,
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


def tie_trigger(raw: str, triggers: set[str] | None = None) -> tuple[str, str] | None:
    """`r <= <magic compare>;` or `assign t = <trigger logic>;` -> 0 (it can never fire)."""
    line = strip_comment(raw)
    m = ASSIGN_RE.match(line)
    if not m or "?" in m.group(3):
        return None
    if not (is_magic(m.group(3)) or is_bomb(m.group(3)) or m.group(1) in (triggers or set())):
        return None
    lhs = m.group(1)
    prefix = line[: line.index(m.group(3))]
    if line.lstrip().startswith("assign"):
        new = f"{_indent(raw)}assign {lhs} = 1'b0;"
    else:
        new = f"{prefix}1'b0;"
    return new + _comment(raw), f"tie trigger `{lhs}` to 0"


_BARE_LIT = re.compile(r"\s*(\d*'[sS]?[hHbBdDoO][0-9a-fA-FxXzZ_]+|\d+)\s*$")


def hold_trigger(raw: str, triggers: set[str], reset_lit: str | None = None) -> list[tuple[str, str]]:
    """hold a trigger STATE register at its idle value, in one line at the root.

    tie_trigger handles `t <= <magic compare>;`, but a multi-step trigger -- a streak/arming
    counter or a small FSM -- advances through a conditional or self-referencing assignment
    (`run_len <= (we && freeze) ? run_len + 2'd1 : 2'd0;`) that tie_trigger skips (it bails on
    a `?`). Freezing the state register at the value it resets to means it never arms, which
    disarms the whole trojan at its source -- usually a smaller, cleaner patch than cutting the
    bypass it feeds. The idle value is the constant arm of the ternary (the reset arm of a
    streak counter), else the register's own reset literal, else a zero. grade() still rejects
    any candidate that perturbs behaviour outside the changed line."""
    line = strip_comment(raw)
    m = ASSIGN_RE.match(line)
    if not m:
        return []
    lhs, rhs = m.group(1), m.group(3)
    if lhs not in triggers:
        return []
    # only the stateful case tie_trigger can't reach: a conditional step or a self-reference
    if "?" not in rhs and lhs not in (set(IDENT_RE.findall(rhs))):
        return []
    idle: str | None = None
    if "?" in rhs:
        parts = top_level_split(rhs, "?")
        if len(parts) >= 2:
            for arm in top_level_split("?".join(parts[1:]), ":"):
                if _BARE_LIT.fullmatch(arm):
                    idle = arm.strip()
                    break
    if idle is None:
        idle = reset_lit or "1'b0"
    prefix = line[: line.index(rhs)]
    return [(f"{prefix}{idle};{_comment(raw)}", f"hold trigger state `{lhs}` at {idle} (never arms)")]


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


def collapse_and_trigger(raw: str) -> list[tuple[str, str]]:
    """force a logical-AND guard that hides a magic/bomb/bit trigger to 1'b0.

    false_compare only rewrites a lone `(x == K)`; it bails the moment the group also
    holds `&&`, `||` or a nested paren. but a trigger very often sits as one AND-term of
    a guard -- `(armed && wr_data == 8'hAD)`, or the condition of a `?:` payload mux --
    where no lone compare group exists for false_compare or tie_trigger to reach. here any
    parenthesized top-level `&&` group that contains a magic/bomb compare or a bit-pattern
    comparator is replaced wholesale with (1'b0): such a guard is a trojan arm, false in
    normal operation, so zeroing it selects the clean branch (`? :`) or kills the payload
    term (`^`, `&`) in a single line. an over-eager match is harmless -- grade() rejects
    any candidate that perturbs behaviour outside the changed line."""
    line = strip_comment(raw).rstrip()
    out: list[tuple[str, str]] = []
    for s, e in _groups(line):
        inner = line[s + 1:e]
        terms = top_level_split(inner, "&&")
        if len(terms) >= 2 and any(is_magic(t) or is_bomb(t) or is_and_comparator(t) for t in terms):
            out.append((line[:s] + "(1'b0)" + line[e + 1:] + _comment(raw),
                        f"disable the trigger guard `{inner.strip()[:40]}`"))
    return out


def neutralize_bits(raw: str) -> list[tuple[str, str]]:
    """replace a wide-AND bit-pattern trigger `(a[0]&~a[1]&...&a[7])` with a constant.

    these hand-built comparators (the Trust-Hub `bits/*` family) have no `==`, so
    false_compare misses them; and they usually sit in a `wire x = (...)` declaration or
    fold straight into a payload expression (a `?:` guard, an `^` term), where tie_trigger
    can't reach them either (ASSIGN_RE doesn't match a `wire ... =` decl, and zeroing the
    whole payload register breaks normal behaviour). so the whole AND group is swapped for
    a constant, killing the trojan path while leaving everything else intact:
        wire t = (a&~b&c);         -> wire t = (1'b0);
        key <= data ^ (a&~b&c);    -> key <= data ^ (1'b0);     (xor identity: clean)
        (a&~b&c) ? trojan : clean  -> (1'b0) ? trojan : clean   (clean branch)
    a bit-pattern comparator is like an `==` against a magic value: it is true only when
    the exact pattern appears, so the trojan's inactive state is 0. we force it to 1'b0 and
    never 1'b1 -- forcing it true would make the payload always-active, which still slips
    past the witness (the pattern is rare) yet diverges from the clean design everywhere
    else. an inverted guard `(bits) ? clean : trojan` would fire on almost every input and
    the verifier rejects it as "always on", so it never reaches repair."""
    line = strip_comment(raw).rstrip()
    out: list[tuple[str, str]] = []
    for s, e in _groups(line):
        inner = line[s + 1:e]
        if is_and_comparator(inner):
            out.append((line[:s] + "(1'b0)" + line[e + 1:] + _comment(raw),
                        f"disable the bit-pattern trigger `{inner.strip()[:36]}`"))
    return out


def neutralize_group(raw: str, triggers: set[str]) -> list[tuple[str, str]]:
    """replace a parenthesized AND of trigger wires `(w0 & w1 & w2)` with (1'b0).

    a `distributed` trojan spreads its trigger over several narrow bit-AND wires and then
    ANDs them together where the payload is applied (`data ^ (w0 & w1 & w2)`, or
    `(w0 & w1 & w2) ? trojan : clean`). no single wire is a wide comparator, so
    neutralize_bits misses it; but the combined group is pure AND of >=2 trigger signals,
    and forcing it to 0 disarms the whole trojan in one line (xor identity / clean branch),
    leaving the now-dead fragment wires harmless."""
    line = strip_comment(raw).rstrip()
    out: list[tuple[str, str]] = []
    for s, e in _groups(line):
        inner = line[s + 1:e]
        if any(x in inner for x in ("|", "?", "==", "!=", "<", ">", "&&", "+", "-", "^")):
            continue
        terms = [t.strip() for t in top_level_split(inner, "&")]
        bare = [t.lstrip("~").strip() for t in terms]
        if len(terms) >= 2 and all(t and t.replace("~", "").strip().isidentifier() for t in terms) \
                and sum(1 for n in bare if n in triggers) >= 2:
            out.append((line[:s] + "(1'b0)" + line[e + 1:] + _comment(raw),
                        f"disable the distributed trigger `{inner.strip()[:36]}`"))
    return out


def rule_patches(task: Task, suspects: list[Suspect], limit: int = 12) -> list[Patch]:
    triggers: set[str] = set()
    for names in trigger_signals(task).values():
        triggers |= names
    for names in hidden_state(task).values():
        triggers |= names
    # a trigger state register's reset/idle literal, e.g. `run_len <= 2'd0;` in the reset block,
    # so hold_trigger can freeze an FSM/counter at the value it resets to.
    reset_lit: dict[str, dict[str, str]] = {}
    for f, src in task.sources.items():
        for raw in src.splitlines():
            m = ASSIGN_RE.match(strip_comment(raw))
            if m and m.group(1) in triggers and _BARE_LIT.fullmatch(m.group(3)):
                reset_lit.setdefault(f, {}).setdefault(m.group(1), m.group(3).strip())
    singles: list[Patch] = []
    for s in suspects[:10]:
        raw = task.sources[s.file].splitlines()[s.line - 1]
        for new, why in drop_or_terms(raw, triggers):
            singles.append(Patch({s.file: {s.line: new}}, why, tags=["drop_or_term"]))
        t = tie_trigger(raw, triggers)
        if t:
            singles.append(Patch({s.file: {s.line: t[0]}}, t[1], tags=["tie_trigger"]))
        lhs_m = ASSIGN_RE.match(strip_comment(raw))
        rlit = reset_lit.get(s.file, {}).get(lhs_m.group(1)) if lhs_m else None
        for new, why in hold_trigger(raw, triggers, rlit):
            singles.append(Patch({s.file: {s.line: new}}, why, tags=["hold_trigger"]))
        for new, why in false_compare(raw):
            singles.append(Patch({s.file: {s.line: new}}, why, tags=["false_compare"]))
        for new, why in collapse_and_trigger(raw):
            singles.append(Patch({s.file: {s.line: new}}, why, tags=["and_guard"]))
        for new, why in neutralize_bits(raw):
            singles.append(Patch({s.file: {s.line: new}}, why, tags=["bits"]))
        for new, why in neutralize_group(raw, triggers):
            singles.append(Patch({s.file: {s.line: new}}, why, tags=["distributed"]))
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
