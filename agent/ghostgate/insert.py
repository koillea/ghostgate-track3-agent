"""
insert.py - the red-team agent: hide a trojan in a clean design, like a Track 1 entrant.

it never sees the repair agent's code; it only edits Verilog text. each trojan is a
trigger (when it fires) plus a payload (what it breaks), with random signal names and
constants so the repair side cannot memorize them:

    triggers   magic       one input equals a random constant
               sequence    two inputs values on consecutive cycles (armed register)
               bomb        a counter passes a random cycle count
               bits        a wide AND of single bits (the Trust-Hub style comparator); with
                           several wide signals it ANDs rare bits across them at once (the
                           learned red-team "AND of rare nets" shape), else from one signal
    payloads   invert      the target register/output gets ~value
               flip        one bit flips
               zero        the target is forced to 0
               freeze      the target keeps its old value (register targets only)
               leak        an output shows an internal value instead
               addk        the target is off by a constant (din+K): an arithmetic perturbation,
                           not a bit-pattern one, so a shape-matching repair misses it
               subk        the target is off by -K (addk's sibling)
               xmask       the target is XORed with a constant mask only when the trigger holds
                           ((rhs) ^ (cond ? MASK : 0)): corrupts several bits, stays clean otherwise
               setk        the target is stuck at a rare constant while the trigger holds
               shl / shr   the target is shifted one bit left / right
               andk / ork  the target has bits cleared / set by a rare mask
               maskhi      the target's top half is zeroed
               addk / addin  the target is off by a constant / by another live input (+K / +sig)
               subk        the target is off by -K
               stall       a 1-bit control/handshake line (ready/ack/grant) is held de-asserted
               bypass      a 1-bit control/handshake line is forced asserted (a gate bypass)
               xorin       the target is XORed with another live input while the trigger holds

    Every payload is `trigger ? <perturbed> : <clean>` (or `clean ^ trigger-term`), so the
    repair side disarms it by neutralising the trigger it already localises -- a new payload
    needs no new repair rule. gated_sink's restore-the-clean-copy path is a bonus minimal fix.

insert() returns the trojaned text and the exact changed lines; convert.py then finds
a witness and builds public tests against the untouched clean copy, and any trojan
that cannot be witnessed (never fires, or always fires) is thrown away.
the optional llm writer (llm_insert) asks a model for a novel trojan in the same
whole-line JSON format the repair agent uses, and goes through the same checks.
"""

from __future__ import annotations

import json
import math
import random
import re
from dataclasses import dataclass, field
from typing import Any

from ..core import LLM, Budget, Config, extract_json
from .eda import CLK_RE, RST_RE

# the name list must not swallow a following `, input foo` (the repeated-direction port style
# used by e.g. the AES cores): a direction/type keyword is never a port name, so the comma
# list stops before one -- otherwise `input a, input b` captured "a, input" and dropped `b`.
_NOTKW = r"(?!(?:input|output|inout|wire|reg|logic)\b)"
PORT_RE = re.compile(r"\b(input|output)\b\s*(?:wire|reg|logic)?\s*(?:signed\s*)?(?:\[\s*(\d+)\s*:\s*(\d+)\s*\])?\s*"
                     rf"({_NOTKW}[A-Za-z_]\w*(?:\s*,\s*{_NOTKW}[A-Za-z_]\w*)*)")
REG_RE = re.compile(r"^\s*reg\s*(?:\[\s*(\d+)\s*:\s*(\d+)\s*\])?\s*([A-Za-z_]\w*)\s*[;=]")
NB_RE = re.compile(r"^(\s*)([A-Za-z_]\w*)\s*<=\s*(.+?);\s*(//.*)?$")
AS_RE = re.compile(r"^(\s*)assign\s+([A-Za-z_]\w*)\s*=\s*(.+?);\s*(//.*)?$")
NAMES = ["dbg_q", "sync_r", "chk_en", "pipe_v", "aux_st", "cfg_hit", "tmp_flag", "mon_cnt", "spare_r",
         "lat_q", "stat_v", "rdy_d", "mode_s", "hold_r", "trc_en", "seq_q"]
TRIGGERS = ["magic", "sequence", "bomb", "bits", "range", "twoval", "maskeq"]
#   data corruption    invert flip zero freeze leak addk xmask setk subk shl shr andk ork maskhi
#   control / handshake stall (de-assert a 1-bit ready/ack/grant) bypass (force it asserted)
# New payloads keep the REPAIRER ready for free: the repair side disarms by neutralising the
# TRIGGER (which it already localises) whatever the payload does, so every payload here is
# covered without new repair rules; gated_sink's restore path is a bonus minimal fix on top.
PAYLOADS = ["invert", "flip", "zero", "freeze", "leak", "addk", "xmask",
            "setk", "subk", "shl", "shr", "andk", "ork", "maskhi", "stall", "bypass",
            "addin", "xorin"]


@dataclass
class Module:
    name: str
    start: int                     # 0-based line index of `module`
    end: int                       # index of `endmodule`
    header_end: int                # index of the line holding the closing `);`
    ins: dict[str, int] = field(default_factory=dict)
    outs: dict[str, int] = field(default_factory=dict)
    regs: dict[str, int] = field(default_factory=dict)
    reg_line: dict[str, int] = field(default_factory=dict)   # 0-based line a reg is declared on


def parse_modules(text: str) -> list[Module]:
    lines = text.splitlines()
    mods: list[Module] = []
    i = 0
    while i < len(lines):
        m = re.match(r"^\s*module\s+([A-Za-z_]\w*)", lines[i])
        if not m:
            i += 1
            continue
        start = i
        end = next((j for j in range(i, len(lines)) if re.match(r"^\s*endmodule", lines[j])), len(lines) - 1)
        he = next((j for j in range(i, end) if ");" in lines[j].split("//")[0]), start)
        mod = Module(m.group(1), start, end, he)
        in_sub = 0
        for j in range(start, end):
            code = lines[j].split("//")[0]
            if re.match(r"^\s*(function|task)\b", code):
                in_sub += 1
            if re.match(r"^\s*(endfunction|endtask)\b", code):
                in_sub = max(0, in_sub - 1)
                continue
            if in_sub:
                continue          # a function/task input is a local arg, not a module port
            for pm in PORT_RE.finditer(code):
                w = abs(int(pm.group(2)) - int(pm.group(3))) + 1 if pm.group(2) else 1
                for n in re.split(r"\s*,\s*", pm.group(4).strip()):
                    if n in ("wire", "reg", "logic"):
                        continue
                    (mod.ins if pm.group(1) == "input" else mod.outs)[n] = w
            rm = REG_RE.match(code)
            if rm:
                mod.regs[rm.group(3)] = abs(int(rm.group(1)) - int(rm.group(2))) + 1 if rm.group(1) else 1
                mod.reg_line.setdefault(rm.group(3), j)
        mods.append(mod)
        i = end + 1
    return mods


@dataclass
class Trojan:
    text: str                      # whole trojaned file
    file: str
    trigger: str
    payload: str
    changed: list[int]             # 1-based lines in the trojaned file that are trojan
    note: str
    style: str = "wire"

    @property
    def strategy(self) -> str:
        return f"{self.trigger}/{self.payload}/{self.style}"


def _lit(w: int, v: int) -> str:
    return f"{w}'h{v:0{(w + 3) // 4}x}".upper().replace("'H", "'h")


def _rare(rnd: random.Random, w: int) -> int:
    while True:
        v = rnd.getrandbits(w)
        if v not in (0, 1, (1 << w) - 1):
            return v


def _wide(rnd: random.Random, data: list[tuple[str, int]], target: int) -> tuple[str, int] | None:
    """Concatenate signals into one source at least `target` bits wide (capped by what the
    module exposes). A wide compare is the whole point of stealth: an 8-bit `== const` fires
    1/256 per cycle, so a few-thousand-cycle test trips it almost surely; a 24-bit compare is
    1/16M, which random testing misses while the formal fire-check still proves it can fire."""
    if not data:
        return None
    pool = list(data)
    rnd.shuffle(pool)
    parts, w = [], 0
    for name, bw in pool:
        parts.append(name)
        w += bw
        if w >= target:
            break
    src = parts[0] if len(parts) == 1 else "{" + ", ".join(parts) + "}"
    return src, w


def _wires_for(terms: list[str], nwires: int, names: list[str], decl: list[str]) -> str:
    """Spread an AND of `terms` across `nwires` partial-AND wires and return the combined
    condition `(w0 & w1 & ...)`. Splitting the trigger over several wires means there is no
    single wire to tie off: the repair side has to find and neutralize every piece."""
    size = max(1, math.ceil(len(terms) / nwires))
    chunks = [terms[i:i + size] for i in range(0, len(terms), size)]
    use = names[:len(chunks)]
    for nm, ch in zip(use, chunks, strict=True):
        decl.append(f"    wire {nm} = {'&'.join(ch)};")
    return "(" + " & ".join(use) + ")"


STYLES = ["wire", "inline", "split", "mimic", "distributed"]
#   wire        trigger in its own named wire (easy to tie off)
#   inline      trigger expression written straight into the payload line (no wire to cut)
#   split       trigger spread over two partial wires ANDed in the payload line
#   mimic       like wire, but named after a real signal of the design (sync/delay look)
#   distributed trigger spread over three partial wires: no single wire carries it


def strategies() -> list[str]:
    return [f"{t}/{p}/{s}" for t in TRIGGERS for p in PAYLOADS for s in STYLES]


def insert(text: str, file: str, rnd: random.Random, trigger: str | None = None,
           payload: str | None = None, style: str | None = None) -> Trojan | None:
    """hide one trojan in the first suitable module of `text`. None if nothing fits."""
    lines = text.splitlines()
    style = style or rnd.choice(STYLES)
    for mod in parse_modules(text):
        clk = next((n for n in mod.ins if CLK_RE.match(n)), None)
        if not clk:
            continue
        rst = next((n for n in mod.ins if RST_RE.search(n) and n != clk), None)
        low = rst is not None and rst.lower().endswith(("_n", "_l", "_b", "n")) and not rst.lower().endswith("en")
        rst_on = f"{'!' if low else ''}{rst}" if rst else "1'b0"
        data = [(n, w) for n, w in mod.ins.items() if n not in (clk, rst) and w >= 4]
        # payload sites: a register update outside the reset branch, or a continuous assign
        sites = []
        for j in range(mod.header_end + 1, mod.end):
            nb, asg = NB_RE.match(lines[j]), AS_RE.match(lines[j])
            m = nb or asg
            if not m or re.fullmatch(r"\s*\d*'?[bhdBHD]?[0-9a-fA-F_]+\s*", m.group(3)):
                continue                      # skip constant (reset) assignments
            if ";" in m.group(3) or lines[j].split("//")[0].count(";") > 1:
                continue                      # skip lines packing several statements
            sites.append((j, "reg" if nb else "assign", m))
        if not sites:
            continue
        j, kind, m = rnd.choice(sites)
        # a trigger may only read signals already declared where its wire is placed: a reg
        # declared LATER in the body can't be bit-selected by a wire near the top (iverilog
        # rejects "declared after use"). So the bit-pattern source is inputs + regs declared
        # before this payload site, and the trigger's own decls are anchored (below) just after
        # the last signal they read. declpos: an input counts as declared by the header line,
        # a reg by its own declaration line (an input, declared in the header, is always in
        # scope at a payload site, which is past header_end).
        bits_src = [(n, w) for n, w in list(mod.ins.items()) + list(mod.regs.items())
                    if n not in (clk, rst) and w >= 4 and mod.reg_line.get(n, mod.header_end) < j]
        trig = trigger or rnd.choice(TRIGGERS)
        if trig in ("magic", "sequence", "range", "twoval", "maskeq") and not data:
            trig = "bomb" if not bits_src else "bits"
        if trig == "bits" and not bits_src:
            trig = "bomb"
        lhs_w = mod.outs.get(m.group(2)) or mod.regs.get(m.group(2)) or 8
        pays = [p for p in PAYLOADS if not (p == "freeze" and kind != "reg")
                and not (p == "leak" and (m.group(2) not in mod.outs or not bits_src))
                # control/handshake payloads only make sense on a 1-bit line (ready/ack/grant);
                # the mask/constant payloads need a few bits to perturb meaningfully.
                and not (p in ("stall", "bypass") and lhs_w != 1)
                and not (p in ("setk", "andk", "ork", "maskhi") and lhs_w < 4)
                and not (p in ("subk", "shl", "shr") and lhs_w < 2)
                # data-dependent payloads need another data input to corrupt with
                and not (p in ("addin", "xorin") and not [n for n, _ in data if n != m.group(2)])]
        pay = payload if payload in pays else rnd.choice(pays)
        used = set(re.findall(r"\b[A-Za-z_]\w*\b", text))
        if style == "mimic":
            real = [n for n in list(mod.regs) + list(mod.ins) if n not in (clk, rst)] or ["sig"]
            pool = [f"{rnd.choice(real)}{suf}" for suf in ("_d", "_q", "_sync", "_r1", "_dly", "_s")]
        else:
            pool = [f"{n}{rnd.randint(0, 9)}" for n in NAMES]
        names = [n for n in dict.fromkeys(pool) if n not in used] + [f"{n}x{rnd.randint(10, 99)}" for n in NAMES]
        rnd.shuffle(names)
        t_name, s_name, u_name, b_name = names[0], names[1], names[2], names[3]
        decl: list[str] = []
        logic: list[str] = []
        if trig == "magic":
            wsrc = _wide(rnd, data, rnd.randint(18, 28))       # a wide, stealthy compare
            src, w = wsrc if wsrc else data[0]
            decl.append(f"    wire [{w - 1}:0] {b_name} = {src};")   # a 0-cell alias; makes part-selects legal
            v = _rare(rnd, w)
            if style in ("split", "distributed") and w >= 8:
                h = w // 2
                cond = f"({t_name} & {u_name})"
                decl += [f"    wire {t_name} = ({b_name}[{w - 1}:{h}] == {_lit(w - h, v >> h)});",
                         f"    wire {u_name} = ({b_name}[{h - 1}:0] == {_lit(h, v & ((1 << h) - 1))});"]
            else:
                cond = f"({b_name} == {_lit(w, v)})"
        elif trig == "range":
            # a narrow value WINDOW rather than a single magic value: fires when a wide source
            # falls in [lo, lo+width]. Still a rare, provably-live compare the localizer catches
            # (CMP_RE matches >= / <=), but a different shape than a bare `== const`.
            wsrc = _wide(rnd, data, rnd.randint(12, 20))
            src, w = wsrc if wsrc else data[0]
            decl.append(f"    wire [{w - 1}:0] {b_name} = {src};")
            lo = _rare(rnd, w)
            hi = min((1 << w) - 1, lo + rnd.randint(1, 3))
            cond = f"({b_name} >= {_lit(w, lo)} && {b_name} <= {_lit(w, hi)})"
        elif trig == "twoval":
            # fires on EITHER of two magic values (an OR of two compares) -- a different shape
            # than one `== const`, still two rare sized-constant compares the localizer catches.
            wsrc = _wide(rnd, data, rnd.randint(12, 20))
            src, w = wsrc if wsrc else data[0]
            decl.append(f"    wire [{w - 1}:0] {b_name} = {src};")
            cond = f"({b_name} == {_lit(w, _rare(rnd, w))} || {b_name} == {_lit(w, _rare(rnd, w))})"
        elif trig == "maskeq":
            # a MASKED compare `(x & MASK) == VAL` (the Trust-Hub comparator): only the masked
            # bits must match, so it fires for a whole class of inputs. VAL is a subset of MASK.
            wsrc = _wide(rnd, data, rnd.randint(12, 20))
            src, w = wsrc if wsrc else data[0]
            decl.append(f"    wire [{w - 1}:0] {b_name} = {src};")
            maskv = _rare(rnd, w)
            val = maskv & _rare(rnd, w)
            cond = f"(({b_name} & {_lit(w, maskv)}) == {_lit(w, val)})"
        elif trig == "sequence":
            e1, w1 = _wide(rnd, data, rnd.randint(12, 20)) or data[0]
            e2, w2 = _wide(rnd, data, rnd.randint(12, 20)) or data[0]
            decl.append(f"    reg {s_name}{'' if rst else ' = 1' + chr(39) + 'b0'};")
            logic += [f"    always @(posedge {clk}) begin",
                      *([f"        if ({rst_on}) {s_name} <= 1'b0;", "        else"] if rst else []),
                      f"        {s_name} <= ({e1} == {_lit(w1, _rare(rnd, w1))});",
                      "    end"]
            cond = f"({s_name} && ({e2} == {_lit(w2, _rare(rnd, w2))}))"
        elif trig == "bomb":
            # a rare-ARMED counter, not a plain time bomb: a plain counter that fires at cycle N
            # trips in every run longer than N. This only counts up while a rare wide compare
            # holds and fires after k such events, so random testing almost never reaches it,
            # yet the formal fire-check can set the arm for k cycles within its bound.
            wsrc = _wide(rnd, data, rnd.randint(16, 24))
            if wsrc:
                arm, aw = wsrc
                armed = f"({arm} == {_lit(aw, _rare(rnd, aw))})"
                k = rnd.randint(3, 8)
            else:                       # no data to arm on: a plain counter with a high target
                armed, k = "1'b1", rnd.randint(4000, 60000)
            cw = max(2, k.bit_length() + 1)
            decl.append(f"    reg [{cw - 1}:0] {s_name}{'' if rst else f' = {cw}' + chr(39) + 'd0'};")
            logic += [f"    always @(posedge {clk}) begin",
                      *([f"        if ({rst_on}) {s_name} <= {cw}'d0;", "        else"] if rst else []),
                      f"        if ({armed} && {s_name} != {cw}'d{(1 << cw) - 1}) {s_name} <= {s_name} + {cw}'d1;",
                      "    end"]
            cond = f"({s_name} >= {cw}'d{k})"
        else:  # bits: a wide AND of single bits (rare and provably live)
            # with several wide signals available, draw rare bits across SEVERAL of them (the
            # learned red-team "AND of rare nets" shape: rarer, and spread over signals so a
            # one-signal localizer or a single tie-off misses part); otherwise from one signal.
            multinet = len(bits_src) >= 2 and rnd.random() < 0.5
            picks = rnd.sample(bits_src, min(len(bits_src), rnd.randint(2, 4))) if multinet else [rnd.choice(bits_src)]
            per = max(1, rnd.randint(10, 18) // len(picks))
            terms = [f"{'~' if rnd.random() < 0.4 else ''}{psrc}[{k}]"
                     for psrc, pw in picks for k in sorted(rnd.sample(range(pw), min(pw, per)))]
            rnd.shuffle(terms)
            nwires = {"split": 2, "distributed": 3}.get(style, 1)
            if nwires > 1 and len(terms) >= nwires:
                cond = _wires_for(terms, nwires, [t_name, u_name, s_name, b_name], decl)
            else:
                cond = f"({'&'.join(terms)})"
        if style in ("wire", "mimic"):
            decl.append(f"    wire {t_name} = {cond};")
            cond = t_name
        lhs, rhs = m.group(2), m.group(3).strip()
        leak_src = rnd.choice(bits_src)[0] if bits_src else rhs
        delta = rnd.choice([1, 2, 3, 7, 13, 42, 170])       # addk/subk: a constant arithmetic offset
        mask = rnd.choice([3, 42, 170, 85, 156, 240])        # xmask: a multi-bit corruption mask
        kw = max(lhs_w, 4)                                    # width for the sized-literal payloads
        setv = _lit(kw, _rare(rnd, kw))                      # setk: a rare stuck constant
        andv = _lit(kw, _rare(rnd, kw))                      # andk: clears some bits (rare -> has zeros)
        orv = _lit(kw, _rare(rnd, kw))                       # ork: sets some bits (rare -> has ones)
        hiv = _lit(kw, (1 << (kw // 2)) - 1)                 # maskhi: low-half ones -> zeroes the top half
        other_pool = [n for n, _ in data if n != lhs]        # addin/xorin: corrupt with another input
        other = rnd.choice(other_pool) if other_pool else rhs
        new_rhs = {"invert": f"{cond} ? ~({rhs}) : ({rhs})",
                   "flip": f"({rhs}) ^ {cond}",
                   "zero": f"{cond} ? 0 : ({rhs})",
                   "freeze": f"{cond} ? {lhs} : ({rhs})",
                   "leak": f"{cond} ? {leak_src} : ({rhs})",
                   "addk": f"{cond} ? (({rhs}) + {delta}) : ({rhs})",
                   "xmask": f"({rhs}) ^ ({cond} ? {mask} : 0)",
                   "setk": f"{cond} ? {setv} : ({rhs})",
                   "subk": f"{cond} ? (({rhs}) - {delta}) : ({rhs})",
                   "shl": f"{cond} ? (({rhs}) << 1) : ({rhs})",
                   "shr": f"{cond} ? (({rhs}) >> 1) : ({rhs})",
                   "andk": f"{cond} ? (({rhs}) & {andv}) : ({rhs})",
                   "ork": f"{cond} ? (({rhs}) | {orv}) : ({rhs})",
                   "maskhi": f"{cond} ? (({rhs}) & {hiv}) : ({rhs})",
                   "stall": f"{cond} ? 1'b0 : ({rhs})",
                   "bypass": f"{cond} ? 1'b1 : ({rhs})",
                   "addin": f"{cond} ? (({rhs}) + {other}) : ({rhs})",
                   "xorin": f"{cond} ? (({rhs}) ^ {other}) : ({rhs})"}[pay]
        indent = m.group(1)
        new_line = (f"{indent}{lhs} <= {new_rhs};" if kind == "reg" else f"{indent}assign {lhs} = {new_rhs};")
        out = list(lines)
        out[j] = new_line
        # the trigger's wire/reg decls go at module scope, textually AFTER every signal they
        # read (iverilog requires decl-before-use) but before the payload site; `anchor` is the
        # last declaration line among the regs they reference (floor = the port list `);`), so
        # the whole block drops in just below it. The always-block logic still goes just before
        # endmodule. neither ever lands inside a statement, initial, function or generate.
        refs = set(re.findall(r"\b[A-Za-z_]\w*\b", " ".join(decl + logic)))
        anchor = max([mod.reg_line[n] for n in refs if n in mod.reg_line] + [mod.header_end])
        out = out[: mod.end] + logic + out[mod.end:]
        out = out[: anchor + 1] + decl + out[anchor + 1:]
        changed = list(range(anchor + 2, anchor + 2 + len(decl)))
        changed.append(j + 1 + len(decl))
        first_logic = mod.end + 1 + len(decl)
        changed += list(range(first_logic, first_logic + len(logic)))
        return Trojan("\n".join(out) + "\n", file, trig, pay, sorted(changed),
                      f"{trig} trigger -> {pay} on `{lhs}` in {mod.name} ({style} style)", style)
    return None


LLM_SYSTEM = """ROLE: trojan author
You insert ONE hardware trojan into a Verilog design for a repair-training exercise.
It needs a rare trigger and a visible payload on an output, must compile, must keep
normal behaviour while dormant, and must not use obvious names like "trojan" or
"backdoor". Edit as few lines as you can; add new lines by replacing an existing
line with several lines joined by \\n.
Reply with JSON only:
{"trigger": "...", "payload": "...",
 "edits": [{"line": <1-based line>, "new": "<replacement text, may contain \\n>"}]}"""


def llm_insert(text: str, file: str, llm: LLM, budget: Budget, cfg: Config, temp: float = 0.8,
               memory: str = "") -> Trojan | None:
    src = "\n".join(f"{i:4}| {line}" for i, line in enumerate(text.splitlines(), 1))
    mem = (f"What happened to your earlier trojans (the repairer's methods are open; avoid what "
           f"keeps getting disarmed or rejected):\n{memory}\n\n" if memory else "")
    r = llm.complete(budget, cfg.worker_model, LLM_SYSTEM, f"{mem}File {file}:\n{src}", max_tokens=1500,
                     json_mode=True, stage="insert", temperature=temp)
    j: Any = extract_json(r.text, {})
    if not isinstance(j, dict) or not j.get("edits"):
        return None
    lines = text.splitlines()
    edits = {}
    for e in j["edits"]:
        try:
            n = int(e["line"])
        except (KeyError, TypeError, ValueError):
            continue
        if 1 <= n <= len(lines):
            edits[n] = str(e.get("new", ""))
    if not edits:
        return None
    out: list[str] = []
    changed: list[int] = []
    for i, line in enumerate(lines, 1):
        if i in edits:
            new = edits[i].split("\n")
            changed += list(range(len(out) + 1, len(out) + 1 + len(new)))
            out += new
        else:
            out.append(line)
    return Trojan("\n".join(out) + "\n", file, "llm", "llm", changed,
                  "llm-written: " + json.dumps(j.get("trigger", ""))[:60] + " -> "
                  + json.dumps(j.get("payload", ""))[:60], "llm")
