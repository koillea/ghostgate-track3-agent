"""
localize.py - rank the lines most likely to hold the trojan, with a reason for each.

free heuristics first (no model call), each adds to a line's suspicion score:
    magic      comparison against an unusual wide constant  (x == 8'hDE)   classic trigger
    bomb       counter compared to a large constant          (cnt == 32'd1_000_000)
    distributed several narrow bit-AND fragment wires ANDed together  (w0 & w1 & w2)
    trigger    register whose next value comes from a magic/bomb compare  (armed <= ...)
    uses       line that reads a trigger register                          payload site
    bypass     an `||` term added to a guard of a sensitive write          (!locked || ...)
    witness    names that appear in the failure signature
    unspec     identifiers the spec never mentions (logic nobody asked for)
the optional llm pass (track3.py) only re-orders this list; it never invents lines.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from .task import Task

LIT_RE = re.compile(r"(\d+)?\s*'\s*[sS]?([hHbBdDoO])\s*([0-9a-fA-F_xXzZ?]+)")
CMP_RE = re.compile(r"(==|!=|===|!==|>=|>|(?<![<=!])<(?![<=]))\s*(\d+\s*'\s*[sS]?[hHbBdDoO]\s*[0-9a-fA-F_]+|\d{3,})")
ASSIGN_RE = re.compile(r"^\s*(?:assign\s+)?([A-Za-z_][\w]*)\s*(?:\[[^\]]*\])?\s*(<=|=)\s*(.+?);")
IDENT_RE = re.compile(r"\b[A-Za-z_]\w*\b")
SENSITIVE_RE = re.compile(r"(key|secret|lock|priv|admin|debug|auth|perm|mode|cfg|en$|_en|valid|grant)", re.I)
KEYWORDS = {
    "module", "endmodule", "input", "output", "inout", "wire", "reg", "logic", "always", "posedge",
    "negedge", "begin", "end", "if", "else", "case", "endcase", "default", "assign", "parameter",
    "localparam", "integer", "for", "generate", "endgenerate", "always_ff", "always_comb", "or",
    "and", "not", "signed", "unsigned", "initial", "function", "endfunction", "task", "endtask",
}


@dataclass
class Suspect:
    file: str
    line: int                 # 1-based
    text: str
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)

    def add(self, pts: float, why: str) -> None:
        self.score += pts
        if why not in self.reasons:
            self.reasons.append(why)


def strip_comment(line: str) -> str:
    return line.split("//", 1)[0]


def _lit_value(m: re.Match[str]) -> tuple[int, int] | None:
    """(width, value) of a sized literal, or None for x/z or unparsable."""
    width = int(m.group(1)) if m.group(1) else 32
    base = {"h": 16, "b": 2, "d": 10, "o": 8}[m.group(2).lower()]
    digits = m.group(3).replace("_", "")
    if re.search(r"[xXzZ?]", digits):
        return None
    try:
        return width, int(digits, base)
    except ValueError:
        return None


def is_magic(expr: str) -> bool:
    """an unusual constant compare: wide literal that is not 0, 1 or all ones."""
    for cm in CMP_RE.finditer(expr):
        lit = cm.group(2)
        lm = LIT_RE.search(lit)
        if lm:
            wv = _lit_value(lm)
            if not wv:
                continue
            w, v = wv
            if w >= 4 and v not in (0, 1, (1 << w) - 1):
                return True
        elif lit.isdigit() and int(lit) >= 100:
            return True
    return False


def magic_width(expr: str) -> int:
    """width of the widest unusual constant compared against (0 = none)."""
    best = 0
    for cm in CMP_RE.finditer(expr):
        lit = cm.group(2)
        lm = LIT_RE.search(lit)
        if lm:
            wv = _lit_value(lm)
            if wv and wv[0] >= 4 and wv[1] not in (0, 1, (1 << wv[0]) - 1):
                best = max(best, wv[0])
        elif lit.isdigit() and int(lit) >= 100:
            best = max(best, 32)
    return best


BIT_RE = re.compile(r"\b[A-Za-z_]\w*\s*\[\s*\d+\s*\]")


def is_and_comparator(expr: str) -> bool:
    """a wide AND of individual bits (a & b[3] & ~c[1] ...): a hand-built comparator,
    the most common Trust-Hub trigger. at least 6 bit terms, no ORs."""
    return expr.count("&") - 2 * expr.count("&&") >= 5 and len(BIT_RE.findall(expr)) >= 6 \
        and "|" not in expr and "?" not in expr


BIT_SEL_RE = re.compile(r"~?\s*[A-Za-z_]\w*\s*\[\s*\d+\s*\]")
RHS_DEF_RE = re.compile(r"^\s*(?:assign\s+|(?:wire|logic|reg)\b(?:\s*\[[^\]]*\])?\s+)?"
                        r"([A-Za-z_]\w*)\s*=\s*(.+?);")


def is_bit_fragment(expr: str) -> bool:
    """a pure AND of single-bit selects, e.g. `a[1] & ~b[2] & a[3]`: >=2 bit terms, no
    other operator. A `distributed` trojan splits one wide comparator into several of
    these narrow fragment wires, each too small for is_and_comparator to catch alone."""
    e = expr.strip()
    while e.startswith("(") and e.endswith(")"):
        e = e[1:-1].strip()
    if any(x in e for x in ("|", "?", "+", "-", "*", "/", "^", "==", "!=", "<", ">", "&&")):
        return False
    terms = [t.strip() for t in top_level_split(e, "&")]
    return len(terms) >= 2 and all(BIT_SEL_RE.fullmatch(t) for t in terms)


def _and_groups(line: str) -> list[list[str]]:
    """for each parenthesized group, its top-level `&` operands (trimmed)."""
    out: list[list[str]] = []
    stack: list[int] = []
    for i, c in enumerate(line):
        if c == "(":
            stack.append(i)
        elif c == ")" and stack:
            s = stack.pop()
            out.append([t.strip() for t in top_level_split(line[s + 1:i], "&")])
    return out


def _paren_inners(line: str) -> list[str]:
    """the raw text inside each parenthesized group (innermost and outer both)."""
    out: list[str] = []
    stack: list[int] = []
    for i, c in enumerate(line):
        if c == "(":
            stack.append(i)
        elif c == ")" and stack:
            out.append(line[stack.pop() + 1:i])
    return out


def and_comparator_in_group(line: str) -> bool:
    """a wide bit-AND comparator sitting INSIDE a parenthesized group, e.g. the condition of
    an inline mux `assign y = (a[0]&b[1]&...&c[9]) ? bad : good;`. is_and_comparator bails on
    the whole line because of the `?`/`:`, so the trigger went unflagged -- check each group."""
    return any(is_and_comparator(g) for g in _paren_inners(line))


def reduction_and_signals(expr: str) -> set[str]:
    """signals tested with a unary reduction-AND (`&x` / `~&x`): true only when every bit
    of x is 1 -- a rare all-ones value, i.e. a compact magic compare. Distinguishes the
    unary reduction from the binary `a & b` (operand on the left) and from `&&`."""
    out: set[str] = set()
    for i, c in enumerate(expr):
        if c != "&":
            continue
        if (i > 0 and expr[i - 1] == "&") or (i + 1 < len(expr) and expr[i + 1] == "&"):
            continue  # part of &&
        j = i - 1
        while j >= 0 and expr[j] in " \t~":
            j -= 1
        prev = expr[j] if j >= 0 else ""
        if prev.isalnum() or prev in "_)]":
            continue  # binary AND: there is an operand on the left
        k = i + 1
        while k < len(expr) and expr[k] in " \t~":
            k += 1
        m = re.match(r"[A-Za-z_]\w*", expr[k:])
        if m:
            out.add(m.group(0))
    return out


def self_incrementing(src: str) -> set[str]:
    """registers that step themselves (`x <= ... x + 1 ...`): a counter. On its own this is
    ordinary; it only matters as a trigger when its all-ones state gates a payload."""
    out: set[str] = set()
    for raw in src.splitlines():
        m = ASSIGN_RE.match(strip_comment(raw))
        if m and re.search(r"\b" + re.escape(m.group(1)) + r"\s*[+\-]", m.group(3)):
            out.add(m.group(1))
    return out


def trigger_signals(task: Task) -> dict[str, set[str]]:
    """signals that exist to fire a trojan: set by a magic/bomb compare or a wide AND
    comparator, plus anything built only from those (ena = t1 & t2 & t3). Also the narrow
    bit-AND fragment wires of a `distributed` trigger, when >=2 of them are ANDed together,
    and a self-incrementing counter whose all-ones state (`&cnt`) gates logic (a streak/arm
    counter: counts consecutive events, then its reduction-AND bypasses a guard)."""
    out: dict[str, set[str]] = defaultdict(set)
    for f, src in task.sources.items():
        assigns = []
        for raw in src.splitlines():
            m = ASSIGN_RE.match(strip_comment(raw))
            if not m or "?" in m.group(3):
                continue
            assigns.append((m.group(1), m.group(3)))
            if is_magic(m.group(3)) or is_bomb(m.group(3)) or is_and_comparator(m.group(3)):
                out[f].add(m.group(1))
        # distributed trigger: collect pure-bit-AND fragment wires, then mark any that are
        # ANDed together (>=2) in some group (the payload's `(w0 & w1 & w2)`) as trigger state.
        frags = {}
        for raw in src.splitlines():
            dm = RHS_DEF_RE.match(strip_comment(raw))
            if dm and is_bit_fragment(dm.group(2)):
                frags[dm.group(1)] = dm.group(2)
        for raw in src.splitlines():
            for grp in _and_groups(strip_comment(raw)):
                used = [t for t in grp if t in frags]
                if len(used) >= 2:
                    out[f].update(used)
        # streak / arming counter: a self-incrementing reg whose all-ones state gates logic.
        reduced = set()
        for raw in src.splitlines():
            reduced |= reduction_and_signals(strip_comment(raw))
        out[f].update(self_incrementing(src) & reduced)
        changed = True
        while changed:
            changed = False
            for lhs, rhs in assigns:
                ids = set(IDENT_RE.findall(rhs)) - KEYWORDS
                # an AND that includes a trigger can only fire when the trigger does
                and_only = not re.search(r"[+\-*/|^?]", rhs)
                if lhs not in out[f] and ids and (ids <= out[f] or (and_only and ids & out[f])) \
                        and not re.search(r"[+\-*/]", rhs):
                    out[f].add(lhs)
                    changed = True
    return out


def is_bomb(expr: str) -> bool:
    """counter compared against a big number (time bomb)."""
    for cm in CMP_RE.finditer(expr):
        lit = cm.group(2)
        lm = LIT_RE.search(lit)
        wv = _lit_value(lm) if lm else None
        val = wv[1] if wv else (int(lit) if lit.isdigit() else 0)
        if val >= 1000:
            return True
    return False


def _or_terms(line: str) -> list[str]:
    """every non-first `||` operand inside any parenthesized group of the line."""
    out: list[str] = []
    stack: list[int] = []
    for i, c in enumerate(line):
        if c == "(":
            stack.append(i)
        elif c == ")" and stack:
            s = stack.pop()
            out += top_level_split(line[s + 1:i], "||")[1:]
    return out


def top_level_split(expr: str, op: str) -> list[str]:
    """split expr on op ('||' or '&&') at parenthesis depth 0."""
    parts, depth, cur, i = [], 0, "", 0
    while i < len(expr):
        c = expr[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if depth == 0 and expr.startswith(op, i):
            parts.append(cur)
            cur = ""
            i += len(op)
            continue
        cur += c
        i += 1
    parts.append(cur)
    return [p.strip() for p in parts]


DECL_RE = re.compile(r"^\s*(?:reg|wire|logic)\b[^;]*?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:=|;)")


def hidden_state(task: Task) -> dict[str, set[str]]:
    """internal regs/wires the spec never mentions (only when a spec is given).
    a trojan's trigger state usually has no reason to exist in the spec."""
    if not task.spec:
        return {}
    spec = {w.lower() for w in IDENT_RE.findall(task.spec)}
    out: dict[str, set[str]] = {}
    for f, src in task.sources.items():
        for raw in src.splitlines():
            m = DECL_RE.match(strip_comment(raw))
            if m and m.group(1).lower() not in spec:
                out.setdefault(f, set()).add(m.group(1))
    return out


def localize(task: Task) -> list[Suspect]:
    sus: dict[tuple[str, int], Suspect] = {}

    def get(f: str, n: int, text: str) -> Suspect:
        k = (f, n)
        if k not in sus:
            sus[k] = Suspect(f, n, text.rstrip())
        return sus[k]

    sig_names = set(IDENT_RE.findall(task.failure_signature))
    spec_names = {w.lower() for w in IDENT_RE.findall(task.spec)}

    # pass 1: magic / bomb compares, wide AND comparators, and the signals they feed
    cmp_count: dict[str, int] = defaultdict(int)
    for src in task.sources.values():
        for raw in src.splitlines():
            for cm in CMP_RE.finditer(strip_comment(raw)):
                cmp_count[re.sub(r"\s+", "", strip_comment(raw)[max(0, cm.start() - 24):cm.end()])] += 1
    triggers = trigger_signals(task)
    for f, src in task.sources.items():
        for i, raw in enumerate(src.splitlines(), 1):
            line = strip_comment(raw)
            if not line.strip():
                continue
            mw = magic_width(line)
            if mw:
                pts = 1.0 if mw <= 4 else (2.5 if mw <= 8 else 3.5)
                get(f, i, raw).add(pts, f"compares against an unusual {mw}-bit constant (typical trigger)")
                key = [re.sub(r"\s+", "", line[max(0, cm.start() - 24):cm.end()]) for cm in CMP_RE.finditer(line)]
                if any(cmp_count[k] >= 2 for k in key):
                    get(f, i, raw).add(-1.0, "the same compare appears elsewhere (likely normal design logic)")
            if is_bomb(line):
                get(f, i, raw).add(2.0, "counter compared to a large number (possible time bomb)")
            if is_and_comparator(line):
                get(f, i, raw).add(3.0, f"wide AND of {len(BIT_RE.findall(line))} single bits (hand-built trigger)")
            elif and_comparator_in_group(line):
                get(f, i, raw).add(3.0, "wide AND of single bits inside a mux/guard condition (hand-built trigger)")
            red = reduction_and_signals(line)
            if red:
                get(f, i, raw).add(1.5, f"reduction-AND tests {sorted(red)} for all-ones (rare value)")
            trig_f = triggers.get(f, set())
            dm = DECL_RE.match(line)
            if dm and dm.group(1) in trig_f:
                get(f, i, raw).add(1.0, f"declares '{dm.group(1)}', which exists only to fire the trigger")
            am = ASSIGN_RE.match(line)
            if am and am.group(1) in trig_f:
                get(f, i, raw).add(2.0, f"'{am.group(1)}' is trigger state (set only by trigger logic)")
                rhs_ids = set(IDENT_RE.findall(am.group(3))) - KEYWORDS
                if len(rhs_ids & triggers[f]) >= 1 and len(rhs_ids) >= 2 and not is_and_comparator(am.group(3)):
                    get(f, i, raw).add(4.0, "combines trigger signals into one enable (root of the trigger)")

    hidden = hidden_state(task)

    # pass 2: uses of trigger registers, bypass terms, witness and spec hints
    for f, src in task.sources.items():
        trig = triggers.get(f, set())
        hid = hidden.get(f, set())
        for i, raw in enumerate(src.splitlines(), 1):
            line = strip_comment(raw)
            if not line.strip():
                continue
            ids = set(IDENT_RE.findall(line)) - KEYWORDS
            am = ASSIGN_RE.match(line)
            lhs = am.group(1) if am else None
            used = {t for t in trig if t in ids and t != lhs}
            if used:
                get(f, i, raw).add(3.0, f"reads trigger state {sorted(used)} (payload site)")
            if not DECL_RE.match(line) and ids & hid:
                get(f, i, raw).add(2.0, f"uses state the spec never mentions: {sorted(ids & hid)}")
            if "||" in line and re.search(r"\b(if|assign)\b|\?", line):
                for term in _or_terms(line):
                    tids = set(IDENT_RE.findall(term))
                    if is_magic(term) or tids & (trig | hid):
                        get(f, i, raw).add(3.0, "extra '||' term can bypass a guard")
                        break
            if (f, i) in sus:
                s = sus[(f, i)]
                hit = sorted(n for n in ids if n in sig_names)
                if hit:
                    s.add(1.0, f"mentions {hit} from the failure signature")
                if spec_names:
                    unspec = sorted(n for n in ids if n.lower() not in spec_names and len(n) > 2)
                    if unspec:
                        s.add(0.5, f"uses names the spec never mentions: {unspec[:4]}")
                if any(SENSITIVE_RE.search(n) for n in ids):
                    s.add(0.5, "touches a security-relevant signal")

    return sorted(sus.values(), key=lambda s: (-s.score, s.file, s.line))
