"""
eda.py - thin, stdlib-only wrappers around the open-source chip tools (OSS CAD Suite).

every function runs a real tool in a temp folder and returns plain data, so the
track 3 loop can grade a candidate patch the same way the GhostGate judges do:

    run(cmd)                 any shell command with a timeout -> ToolRun
    parse_ok(files, top)     does yosys accept the design?
    ports(files, top)        port names, directions and widths (from yosys json)
    cell_count(files, top)   synthesized cell count (yosys synth; stat), the area proxy
    equiv(gold, gate, top)   bounded + inductive equivalence (yosys equiv_*)
    cosim(a, b, top)         random co-simulation of two versions with iverilog;
                             counts cycles where any output differs
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ToolRun:
    """result of one tool call. ok is the exit status; out is stdout+stderr (tail kept)."""
    cmd: str
    ok: bool
    out: str
    seconds: float = 0.0


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def run(cmd: str, cwd: str | Path | None = None, timeout: int = 600,
        env: dict[str, str] | None = None, keep: int = 6000) -> ToolRun:
    """run a shell command. never raises for tool failures; timeouts count as failure."""
    import time
    t0 = time.time()
    full_env = {**os.environ, **(env or {})}
    try:
        p = subprocess.run(cmd, shell=True, cwd=cwd, env=full_env, timeout=timeout,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        out, ok = p.stdout, p.returncode == 0
    except subprocess.TimeoutExpired as e:
        raw = e.stdout
        out = (raw.decode(errors="replace") if isinstance(raw, bytes) else (raw or "")) + "\n[timeout]"
        ok = False
    return ToolRun(cmd, ok, out[-keep:], round(time.time() - t0, 2))


def _yq(p: str | Path) -> str:
    """quote a path INSIDE a yosys script. yosys's own command parser treats single quotes
    as literal characters and only groups on double quotes, so shlex.quote (which single-quotes
    a path with a space) makes yosys read e.g. `'/tmp/sp` and report "File '/tmp/sp' not found".
    Double-quote instead. The whole script is still shell-quoted separately by _yosys / run()."""
    return '"' + str(p) + '"'


def _reads(files: Sequence[str | Path]) -> str:
    """yosys read commands; .sv files get -sv."""
    parts = []
    for f in files:
        flag = " -sv" if str(f).endswith(".sv") else ""
        parts.append(f"read_verilog{flag} {_yq(f)}")
    return "; ".join(parts)


def _yosys(script: str, timeout: int = 600) -> ToolRun:
    return run(f"yosys -q -p {shlex.quote(script)}", timeout=timeout)


def parse_ok(files: Sequence[str | Path], top: str) -> ToolRun:
    return _yosys(f"{_reads(files)}; hierarchy -check -top {top}; proc", timeout=120)


def ports(files: Sequence[str | Path], top: str) -> dict[str, tuple[str, int]]:
    """{name: (direction, width)} for the top module, in declaration order."""
    with tempfile.TemporaryDirectory() as d:
        js = Path(d) / "d.json"
        r = _yosys(f"{_reads(files)}; hierarchy -top {top}; proc; write_json {_yq(js)}", timeout=120)
        if not r.ok or not js.exists():
            return {}
        data = json.loads(js.read_text())
    mod = data.get("modules", {}).get(top, {})
    return {n: (p["direction"], len(p["bits"])) for n, p in mod.get("ports", {}).items()}


def cell_count(files: Sequence[str | Path], top: str) -> int | None:
    """number of cells after a generic synth: the area proxy for the area budget."""
    r = run(f"yosys -p {shlex.quote(_reads(files) + f'; synth -top {top}; stat')}", timeout=600)
    if not r.ok:
        return None
    m = re.findall(r"^\s*(\d+)\s+cells\s*$", r.out, re.M) or \
        re.findall(r"Number of cells:\s+(\d+)", r.out)
    return int(m[-1]) if m else None


def equiv(gold: Sequence[str | Path], gate: Sequence[str | Path], top: str, seq: int = 5) -> ToolRun:
    """formal equivalence of two versions of `top` (same idea as Kenneth's `make equiv`).
    ok means proven equivalent within yosys equiv_simple/equiv_induct."""
    s = (f"{_reads(gold)}; hierarchy -top {top}; proc; opt_clean; rename {top} gold; design -stash gold; "
         f"{_reads(gate)}; hierarchy -top {top}; proc; opt_clean; rename {top} gate; design -stash gate; "
         "design -copy-from gold -as gold gold; design -copy-from gate -as gate gate; "
         "equiv_make gold gate equiv; hierarchy -top equiv; async2sync; "
         f"equiv_simple -seq {seq}; equiv_induct -seq {seq}; equiv_status -assert")
    return _yosys(s, timeout=600)


CLK_RE = re.compile(r"^(i_)?(\w*_)?(clk|clock)(_i|_in)?$", re.I)
RST_RE = re.compile(r"(rst|reset)", re.I)


@dataclass
class CosimResult:
    ok: bool               # the simulation itself ran
    cycles: int
    mismatches: int        # cycles where any output differed (after reset)
    first: str = ""        # first mismatching cycle, for the report
    log: str = ""


def cosim(a_files: Sequence[str | Path], b_files: Sequence[str | Path], top: str,
          cycles: int = 20000, seed: int = 1, hold: dict[str, int] | None = None,
          runs: int = 20, timeout: int = 120) -> CosimResult:
    """drive both versions with the same random inputs and compare every output each
    cycle. random stimulus almost never fires a trojan trigger, so a correct patch
    should match the original here: this is the free proxy for "equivalent outside
    the changed lines". the cycles are split into `runs` short runs, each starting
    from reset, so a time bomb (a counter that fires after N cycles) stays asleep.
    `hold` pins chosen inputs to a constant."""
    if not (have("yosys") and have("iverilog") and have("vvp")):
        return CosimResult(False, 0, 0, log="yosys/iverilog not on PATH")
    p = ports(a_files, top)
    if not p:
        return CosimResult(False, 0, 0, log="could not read ports")
    hold = hold or {}
    with tempfile.TemporaryDirectory() as d:
        dd = Path(d)
        for tag, files in (("A", a_files), ("B", b_files)):
            # flatten so both copies can share one simulation without module name clashes
            r = _yosys(f"{_reads(files)}; hierarchy -top {top}; proc; flatten; opt_clean; "
                       f"rename {top} dut_{tag}; write_verilog -noattr {_yq(dd / (tag + '.v'))}", timeout=300)
            if not r.ok:
                return CosimResult(False, 0, 0, log=r.out)
        ins = [(n, w) for n, (dr, w) in p.items() if dr == "input"]
        outs = [(n, w) for n, (dr, w) in p.items() if dr == "output"]
        clk = next((n for n, _ in ins if CLK_RE.match(n)), None)
        rsts = [(n, w) for n, w in ins if RST_RE.search(n) and n != clk]
        decl, conn_a, conn_b, drive, cmp_ = [], [], [], [], []
        for n, w in ins:
            decl.append(f"reg [{w - 1}:0] {n};")
            conn_a.append(f".{n}({n})")
            conn_b.append(f".{n}({n})")
        for n, w in outs:
            decl.append(f"wire [{w - 1}:0] a_{n}, b_{n};")
            conn_a.append(f".{n}(a_{n})")
            conn_b.append(f".{n}(b_{n})")
            cmp_.append(f"(a_{n} !== b_{n})")
        for n, w in ins:
            if n == clk or any(n == r for r, _ in rsts):
                continue
            if n in hold:
                drive.append(f"{n} = {hold[n]};")
            else:
                words = (w + 31) // 32
                rnd = "{" + ", ".join(["$random(seed)"] * words) + "}" if words > 1 else "$random(seed)"
                drive.append(f"{n} = {rnd};")
        def rst_val(n: str, active: bool) -> str:
            low = n.lower().endswith(("_n", "n", "_b", "_l")) and not n.lower().endswith("en")
            return ("0" if low else "1") if active else ("1" if low else "0")
        rst_on = " ".join(f"{n} = {rst_val(n, True)};" for n, _ in rsts)
        rst_off = " ".join(f"{n} = {rst_val(n, False)};" for n, _ in rsts)
        diff = " || ".join(cmp_) or "1'b0"
        show = " ".join(f"$display(\"  {n}: %h vs %h\", a_{n}, b_{n});" for n, _ in outs)
        clk_stmt = f"{clk} = 0;" if clk else ""
        runs = max(1, runs)
        per_run = max(1, cycles // runs)
        tick = (f"#5 {clk} = 1; #5 {clk} = 0;" if clk else "#10;")
        tb = f"""`timescale 1ns/1ps
module tb;
  integer seed = {seed}; integer i; integer r; integer mism = 0;
  {' '.join(decl)}
  dut_A ua({', '.join(conn_a)});
  dut_B ub({', '.join(conn_b)});
  initial begin
    {clk_stmt}
    for (r = 0; r < {runs}; r = r + 1) begin
    {' '.join(d for d in drive)} {rst_on}
    repeat (4) begin {tick} end
    {rst_off}
    for (i = 0; i < {per_run}; i = i + 1) begin
      {' '.join(drive)}
      {tick}
      if ({diff}) begin
        if (mism == 0) begin $display("FIRST_MISMATCH run %0d cycle %0d", r, i); {show} end
        mism = mism + 1;
      end
    end
    $display("RUNDONE %0d %0d", r + 1, mism); $fflush;
    end
    $display("MISMATCHES %0d", mism);
    $finish;
  end
endmodule
"""
        (dd / "tb.v").write_text(tb)
        r = run("iverilog -g2012 -o sim tb.v A.v B.v && vvp -n sim", cwd=dd, timeout=600)
        m = re.search(r"MISMATCHES (\d+)", r.out)
        if not m:
            return CosimResult(False, 0, 0, log=r.out)
        first = r.out.split("FIRST_MISMATCH", 1)[1][:400] if "FIRST_MISMATCH" in r.out else ""
        return CosimResult(True, cycles, int(m.group(1)), first.strip(), r.out[-2000:])
