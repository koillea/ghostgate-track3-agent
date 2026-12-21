"""
gated_sink.py - find output/state writes whose value is the plain data input EXCEPT when a
data-derived condition fires (the payload of a trigger-gated trojan), and the patch that
restores the plain copy.

    perm    <= cond ? ~(din) : (din);          invert   -> perm <= din;
    key_reg <= cond ? key_reg : (wr_data);     freeze   -> key_reg <= wr_data;
    key_reg <= cond ? 0 : (wr_data);           zero     -> key_reg <= wr_data;
    perm    <= cond ? ((din) + 3) : (din);     offset   -> perm <= din;
    perm    <= cond ? 8'hA5 : (din);           gated    -> perm <= din;
    status  <= cond ? key[i*8 +: 8] : 8'hA5;   leak     -> status <= 8'hA5;
    b       <= cond ? a : din2;                mux      -> b <= din2;
    assign status = cond ? ~(x) : (x);         invert   -> assign status = x;
    perm    <= (din) ^ (s && (din == 8'hBF));  xor      -> perm <= din;
    perm    <= (din) ^ (cond ? 8'h2A : 0);     xor      -> perm <= din;

The rule is general: a data write whose value is one steady clean source EXCEPT when a
data-derived condition fires is a trojan, WHATEVER the perturbed branch does (invert, zero,
freeze, an arithmetic offset, a magic constant, an xor-mask, a secret leaked onto a port,
a swap between two data sources, ...). We can't always tell by inspection which branch is
the clean one -- a leak (`cond ? key : 8'hA5`) and a corruption (`cond ? 0 : din`) are the
same shape read from opposite sides -- so EVERY branch that could be a steady clean value
(a plain data signal, or a constant literal; never `lhs` itself) is emitted as a restore
candidate, and grade.py keeps whichever restore makes the witness pass and preserves
behaviour. `cond` must be data-derived trigger logic: after following wire/reg definitions
it holds a compare against a sized constant, an AND of >=2 single-bit selects, or a
self-incrementing counter. A plain mux between two data signals on a NON-trigger control
input (`sel ? a : b`) is NOT flagged -- the trigger check gates the both-plain case.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .localize import CMP_RE, IDENT_RE, KEYWORDS, self_incrementing, strip_comment
from .task import Task

SINK_RE = re.compile(r"^(\s*)(assign\s+)?([A-Za-z_]\w*)\s*(<=|=)\s*(.+?);\s*$")
DEF_RE = re.compile(r"^\s*(?:wire|assign|reg|logic)?\s*(?:\[[^\]]*\])?\s*([A-Za-z_]\w*)\s*(?:<=|=)\s*(.+?);")
BIT_SEL = re.compile(r"~?\s*[A-Za-z_]\w*\s*\[\s*\d+\s*\]")
LIT = re.compile(r"^\s*(\d+\s*'\s*[sS]?[hHbBdD]\s*[0-9a-fA-F_]+|\d+)\s*$")


@dataclass
class GatedSink:
    file: str
    line: int
    lhs: str
    plain: str
    cond: str
    shape: str
    new: str


def _strip_parens(e: str) -> str:
    e = e.strip()
    while e.startswith("(") and e.endswith(")"):
        depth = 0
        for i, ch in enumerate(e):
            depth += ch == "("
            depth -= ch == ")"
            if depth == 0 and i < len(e) - 1:
                return e
        e = e[1:-1].strip()
    return e


def _split_ternary(rhs: str) -> tuple[str, str, str] | None:
    depth, q = 0, -1
    for i, ch in enumerate(rhs):
        depth += ch in "([{"
        depth -= ch in ")]}"
        if depth == 0 and ch == "?" and q < 0:
            q = i
        elif depth == 0 and ch == ":" and q >= 0:
            return rhs[:q], rhs[q + 1:i], rhs[i + 1:]
    return None


def _split_xor(rhs: str) -> tuple[str, str] | None:
    depth = 0
    for i, ch in enumerate(rhs):
        depth += ch in "([{"
        depth -= ch in ")]}"
        if depth == 0 and ch == "^" and rhs[i + 1:i + 2] != "~":
            return rhs[:i], rhs[i + 1:]
    return None


def _is_plain(e: str) -> bool:
    e = _strip_parens(e)
    return bool(re.fullmatch(r"[A-Za-z_]\w*(\s*\[[^\]]*\])?", e) or re.fullmatch(r"\{[^?]*\}", e))


def _expand(expr: str, defs: dict[str, list[str]], depth: int = 6) -> str:
    seen: set[str] = set()
    out = [expr]
    frontier = set(IDENT_RE.findall(expr)) - KEYWORDS
    for _ in range(depth):
        nxt: set[str] = set()
        for name in frontier - seen:
            seen.add(name)
            for rhs in defs.get(name, []):
                out.append(rhs)
                nxt |= set(IDENT_RE.findall(rhs)) - KEYWORDS
        frontier = nxt
    return " ;; ".join(out)


def _triggerish(cond: str, defs: dict[str, list[str]], counters: set[str]) -> str | None:
    text = _expand(cond, defs)
    for cm in CMP_RE.finditer(text):
        return f"compare `{cm.group(0).strip()}`"
    for part in text.split(";;"):
        if len(BIT_SEL.findall(part)) >= 2 and "&" in part:
            return "AND of single-bit selects"
    hit = (set(IDENT_RE.findall(text)) - KEYWORDS) & counters
    if hit:
        return f"counter `{sorted(hit)[0]}`"
    return None


def gated_sinks(task: Task) -> list[GatedSink]:
    out: list[GatedSink] = []
    for f, src in task.sources.items():
        lines = src.splitlines()
        defs: dict[str, list[str]] = {}
        for raw in lines:
            line = strip_comment(raw)
            for stmt in re.split(r"(?<=;)", line):
                m = DEF_RE.match(re.sub(r"^\s*(if\s*\(.*\)|else)\s*", "", stmt))
                if m:
                    defs.setdefault(m.group(1), []).append(m.group(2))
        counters = self_incrementing(src)
        for n, raw in enumerate(lines, 1):
            m = SINK_RE.match(strip_comment(raw))
            if not m or re.match(r"\s*(wire|reg|logic|input|output)\b", raw):
                continue
            indent, assign, lhs, op, rhs = m.groups()
            t = _split_ternary(rhs)
            # Every branch that could be the steady clean value becomes a restore candidate;
            # grade.py keeps the one whose restore makes the witness pass and preserves
            # behaviour. A trigger-gated leak (`cond ? key : 8'hA5`) and a trigger-gated
            # corruption (`cond ? 0 : din`) are the same shape read from opposite branches,
            # so we can't tell the clean value by inspection -- we offer both and let grading
            # decide. `(restore_value, shape)` pairs:
            cands: list[tuple[str, str]] = []
            cond = None
            if t:
                c, a, b = t
                cond = c
                for keep, other in ((b, a), (a, b)):
                    ks = _strip_parens(keep)
                    # a clean value is a plain data signal or a constant literal...
                    if not (_is_plain(keep) or LIT.match(ks)):
                        continue
                    # ...but never `lhs` itself (restoring `x <= x` is a latch, not a fix).
                    if lhs in IDENT_RE.findall(keep):
                        continue
                    o = _strip_parens(other).replace(" ", "")
                    k = ks.replace(" ", "")
                    if o in (f"~({k})", f"~{k}"):
                        shape = "invert"
                    elif o == lhs:
                        shape = "freeze"
                    elif LIT.match(o):
                        shape = "zero"
                    elif _is_plain(other):
                        # the other branch is also a plain signal: a trigger-gated route
                        # between two data sources (leak / swap). Flagged only because the
                        # condition is a trigger (checked below); a non-trigger `sel ? a : b`
                        # control mux falls out when _triggerish() returns None.
                        shape = "mux"
                    else:
                        # any other perturbation of the plain copy (arithmetic offset, a
                        # magic constant, a masked value, ...).
                        shape = "offset" if re.search(r"[-+]", o) else "gated"
                    cands.append((ks, shape))
            else:
                x = _split_xor(rhs)
                # `plain ^ <trigger-term>` corrupts the data only when the term is non-zero;
                # the term may be a gated constant (`cond ? MASK : 0`) or raw trigger logic.
                if x and _is_plain(x[0]):
                    cond = x[1]
                    cands.append((_strip_parens(x[0]), "xor"))
                elif x and _is_plain(x[1]):
                    cond = x[0]
                    cands.append((_strip_parens(x[1]), "xor"))
            if not cands or cond is None:
                continue
            why = _triggerish(cond, defs, counters)
            if not why:
                continue
            seen_new: set[str] = set()
            for plain, shape in cands:
                new = f"{indent}{assign or ''}{lhs} {op} {plain};"
                if new in seen_new:
                    continue
                seen_new.add(new)
                out.append(GatedSink(f, n, lhs, plain, _strip_parens(cond), f"{shape} ({why})", new))
    return out
