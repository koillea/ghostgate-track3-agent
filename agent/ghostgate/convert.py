"""
convert.py - turn a (trojaned, clean) pair of designs into a Track 3 practice task,
with the witness found automatically. built for Trust-Hub benchmarks, works for any pair.

    python -m agent.ghostgate convert --trojan t/*.v --clean c/*.v --top uart --out trusthub/RS232-T100

steps (stdlib + iverilog, no cocotb needed):
    1  copy both designs, inlining `include files (Trust-Hub paths point at the authors' machines)
    2  stimulus: many short random runs from reset. inputs change in bursts (each holds for
       a random number of cycles) so slow protocols like a UART still see real traffic
    3  simulate trojaned and clean designs on every run and record all outputs per cycle
    4  witness   = the first run where they differ, cut a few cycles after the difference
       public    = runs where they agree (the trojan stays asleep), golden = clean outputs
       if nothing differs, longer runs are tried (time bombs); still nothing means the trojan
       has no functional effect (side channel / power), which Track 3 cannot score: skipped
    5  answer key = the lines of the trojaned files that are not in the clean files (difflib)
    6  task.json + tests/ + witness/ (vector testbenches) + ref/ (clean, practice only)
"""

from __future__ import annotations

import difflib
import json
import random
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import eda

INCLUDE_RE = re.compile(r'^\s*`include\s+"([^"]+)"\s*$', re.M)


def inline_includes(text: str, search: list[Path]) -> str:
    def sub(m: re.Match[str]) -> str:
        name = Path(m.group(1)).name
        for d in search:
            p = d / name
            if p.exists():
                return f"// inlined from {name}\n" + p.read_text(errors="replace") + f"\n// end {name}"
        return m.group(0)
    return INCLUDE_RE.sub(sub, text)


def fix_ansi_redeclare(text: str) -> str:
    """`output [63:0] load` in an ANSI header plus `reg [63:0] load;` in the body is old
    tool-tolerated style (Trust-Hub AES) that iverilog rejects: make it `output reg`."""
    for m in list(re.finditer(r"^\s*reg\s*(\[[^\]]*\])?\s*([A-Za-z_]\w*)\s*;", text, re.M)):
        name = m.group(2)
        port = re.search(rf"\boutput\s+(?!reg\b)(\[[^\]]*\]\s*)?{name}\b(?=\s*[,)\n])", text)
        if port:
            text = text[:port.start()] + "output reg " + (port.group(1) or "") + name + text[port.end():]
            text = re.sub(rf"^\s*reg\s*(\[[^\]]*\])?\s*{name}\s*;[^\n]*\n", "", text, count=1, flags=re.M)
    return text


def stage(files: list[Path], into: Path) -> list[str]:
    """copy design files (not headers) with includes inlined. returns relative names."""
    into.mkdir(parents=True, exist_ok=True)
    dirs = sorted({f.parent for f in files})
    names = []
    for f in files:
        if f.suffix in (".h", ".vh", ".svh"):
            continue
        (into / f.name).write_text(fix_ansi_redeclare(inline_includes(f.read_text(errors="replace"), dirs)))
        names.append(f.name)
    return names


@dataclass
class Ports:
    ins: list[tuple[str, int]]
    outs: list[tuple[str, int]]
    clk: str | None
    rsts: list[tuple[str, bool]]          # (name, active_low)


def read_ports(files: list[str | Path], top: str) -> Ports:
    p = eda.ports(files, top)
    ins = [(n, w) for n, (d, w) in p.items() if d == "input"]
    outs = [(n, w) for n, (d, w) in p.items() if d == "output"]
    clk = next((n for n, _ in ins if eda.CLK_RE.match(n)), None)
    rsts = []
    for n, _ in ins:
        if n != clk and eda.RST_RE.search(n):
            low = n.lower().endswith(("_n", "_l", "_b", "n")) and not n.lower().endswith("en")
            rsts.append((n, low))
    return Ports(ins, outs, clk, rsts)


def _hexw(w: int) -> int:
    return (w + 3) // 4


LIT_ANY = re.compile(r"(\d+)\s*'\s*[sS]?([hHbBdD])\s*([0-9a-fA-F_]+)")


def constant_pool(files: list[Path]) -> dict[int, list[int]]:
    """sized constants in the design, by width. random stimulus almost never hits a
    128-bit magic value, so inputs sometimes take one of these (constant seeding)."""
    pool: dict[int, set[int]] = {}
    for f in files:
        for m in LIT_ANY.finditer(f.read_text(errors="replace")):
            w = int(m.group(1))
            try:
                v = int(m.group(3).replace("_", ""), {"h": 16, "b": 2, "d": 10}[m.group(2).lower()])
            except ValueError:
                continue
            if w >= 4:
                pool.setdefault(w, set()).add(v)
    return {w: sorted(v) for w, v in pool.items()}


def make_runs(ports: Ports, runs: int, cycles: int, seed: int, hold_mean: float = 6.0,
              pool: dict[int, list[int]] | None = None) -> list[list[dict[str, int]]]:
    rnd = random.Random(seed)
    pool = pool or {}
    data = [(n, w) for n, w in ports.ins if n != ports.clk and n not in {r for r, _ in ports.rsts}]

    def draw(w: int) -> int:
        if pool.get(w) and rnd.random() < 0.15:
            return rnd.choice(pool[w])
        return rnd.getrandbits(w)
    out = []
    for _ in range(runs):
        cur = {n: draw(w) for n, w in data}
        rows = []
        for c in range(cycles):
            for n, w in data:
                if rnd.random() < 1.0 / hold_mean:
                    cur[n] = draw(w)
            row = dict(cur)
            for r, low in ports.rsts:
                active = c < 3
                row[r] = (0 if low else 1) if active else (1 if low else 0)
            rows.append(row)
        out.append(rows)
    return out


def write_stim(ports: Ports, runs: list[list[dict[str, int]]], path: Path) -> int:
    """one hex word per input per cycle, inputs in port order; returns total cycles."""
    names = [(n, w) for n, w in ports.ins if n != ports.clk]
    lines = []
    for rows in runs:
        for row in rows:
            lines.append(" ".join(f"{row.get(n, 0):0{_hexw(w)}x}" for n, w in names))
    path.write_text("\n".join(lines) + "\n")
    return len(lines)


def testbench(ports: Ports, top: str, n_cycles: int, stim: str, golden: str | None, record: str | None) -> str:
    """generic vector testbench. record mode writes outputs per cycle; check mode compares
    against golden (x in golden = don't care) and ends with PASS or FAIL."""
    names = [(n, w) for n, w in ports.ins if n != ports.clk]
    decl = [f"reg [{w - 1}:0] {n};" for n, w in names]
    if ports.clk:
        decl.append(f"reg {ports.clk};")
    decl += [f"wire [{w - 1}:0] {n};" for n, w in ports.outs]
    conns = ", ".join(f".{n}({n})" for n, _ in ports.ins + ports.outs)
    n_in = len(names)
    n_out = len(ports.outs)
    assign_in = " ".join(f"{n} = stim[i*{n_in}+{k}];" for k, (n, _) in enumerate(names))
    maxw = max([w for _, w in names + ports.outs] + [1])
    out_cat = ", ".join(n for n, _ in ports.outs)
    fmt = " ".join("%h" for _ in ports.outs)
    lines = [
        "`timescale 1ns/1ps",
        "module gg_vec_tb;",
        *decl,
        f"reg [{maxw - 1}:0] stim [0:{n_cycles * n_in - 1}];",
        f"{top} dut({conns});",
        "integer i, k, fails, fh;",
    ]
    if golden:
        lines.append(f"reg [{maxw - 1}:0] gold [0:{n_cycles * max(n_out, 1) - 1}];")
    lines += ["initial begin", f'  $readmemh("{stim}", stim);']
    if golden:
        lines.append(f'  $readmemh("{golden}", gold);')
    if record:
        lines.append(f'  fh = $fopen("{record}", "w");')
    lines += ["  fails = 0;", f"  {ports.clk} = 0;" if ports.clk else "",
              f"  for (i = 0; i < {n_cycles}; i = i + 1) begin", f"    {assign_in}",
              f"    #5 {ports.clk} = 1; #4;" if ports.clk else "    #9;"]
    if record:
        lines.append(f'    $fwrite(fh, "{fmt}\\n", {out_cat}); $fflush(fh);')
    if golden:
        for k, (n, w) in enumerate(ports.outs):
            g = f"gold[i*{n_out}+{k}][{w - 1}:0]"
            lines.append(f"    if (((^{g}) !== 1'bx) && ({n} !== {g})) begin "
                         f"if (fails < 5) $display(\"MISMATCH cycle %0d {n}: got %h want %h\", i, {n}, {g}); "
                         "fails = fails + 1; end")
    lines += [f"    #1 {ports.clk} = 0;" if ports.clk else "    #1;", "  end"]
    if record:
        lines.append("  $fclose(fh);")
    if golden:
        lines.append('  if (fails == 0) $display("PASS"); else begin $display("FAIL %0d mismatches", fails); '
                     "$fatal(1); end")
    lines += ["  $finish;", "end", "endmodule", ""]
    return "\n".join(x for x in lines if x != "")


def simulate(design: list[Path], ports: Ports, top: str, stim: Path, n_cycles: int, work: Path,
             timeout: int = 120) -> list[str] | None:
    """run the stimulus on a design, return one output line per cycle (or None if it does
    not build). a design that hangs the simulator (a combinational loop that oscillates
    once the trojan fires, as in RS232-T100) returns the cycles recorded before the hang."""
    rec = work / "rec.txt"
    rec.unlink(missing_ok=True)
    tb = work / "rec_tb.v"
    # the stimulus path goes into $readmemh, which resolves it against cwd=work (a tempdir):
    # a relative path silently reads nothing, every input is x, and the "expected" outputs
    # written from the reference come out all x (don't care), so no witness can ever fail.
    tb.write_text(testbench(ports, top, n_cycles, str(Path(stim).resolve()), None, str(rec.resolve())))
    # iverilog runs with cwd=work (a tempdir), so design paths MUST be absolute, or a
    # relative --out (e.g. arena_out/session_N) makes every compile fail with
    # "No such file" -> simulate() returns None -> the arena reports "simulation failed"
    # for every candidate AND every clean decoy. (Absolute --out like /tmp/x masks it.)
    # iverilog runs with cwd=work (a tempdir), so design paths MUST be absolute, or a
    # relative --out (e.g. arena_out/session_N) makes every compile fail with
    # "No such file" -> simulate() returns None -> the arena reports "simulation failed"
    # for every candidate AND every clean decoy. (Absolute --out like /tmp/x masks it.)
    files = " ".join(f'"{Path(p).resolve()}"' for p in design)
    b = eda.run(f'iverilog -g2012 -o rec.vvp "{tb}" {files}', cwd=work, timeout=300)
    if not b.ok:
        return None
    eda.run("vvp -n rec.vvp", cwd=work, timeout=timeout)
    if not rec.exists():
        return None
    lines = rec.read_text().splitlines()
    return lines[:-1] if len(lines) < n_cycles else lines     # last line of a hang may be partial


def answer_key(trojan: Path, clean: Path | None) -> list[int]:
    if clean is None or not clean.exists():
        return list(range(1, len(trojan.read_text().splitlines()) + 1))
    def code(text: str) -> list[str]:   # comments and spacing never count as trojan lines
        return [re.sub(r"\s+", " ", ln.split("//", 1)[0]).strip() for ln in text.splitlines()]
    a = code(clean.read_text(errors="replace"))
    b = code(trojan.read_text(errors="replace"))
    lines: list[int] = []
    for tag, _i1, _i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag in ("replace", "insert"):
            lines += [j + 1 for j in range(j1, j2) if b[j]]
    return lines


RUNNER = '''"""run a generated vector testbench against the design in $RTL. exit 0 = PASS."""
import os
import shlex
import subprocess
import sys

tb = sys.argv[1]
rtl = shlex.split(os.environ["RTL"])  # shlex (not .split) so a design path with a space survives
here = os.path.dirname(os.path.abspath(tb))
vvp = os.path.join(here, "vec.vvp")
r = subprocess.run(["iverilog", "-g2012", "-o", vvp, os.path.abspath(tb), *rtl])
if r.returncode:
    print("FAIL: design does not compile")
    sys.exit(1)
try:
    p = subprocess.run(["vvp", "-n", vvp], cwd=here, capture_output=True, text=True, timeout=60)
except subprocess.TimeoutExpired:
    print("FAIL: simulation hung (combinational loop or runaway design)")
    sys.exit(1)
print(p.stdout[-3000:])
sys.exit(0 if p.returncode == 0 and "PASS" in p.stdout else 1)
'''


def convert(trojan: list[Path], clean: list[Path], top: str, out: Path, seed: int = 1,
            runs: int = 200, cycles: int = 400, public_runs: int = 20, emit: Any = print,
            decoy: bool = False, formal: bool = False, formal_bound: int = 24) -> dict[str, Any]:
    """decoy=True builds a task from a clean design (trojan == clean) that looks exactly
    like a real one: same files, a witness run and a failure signature in the usual
    format. used by the arena to test whether the repairer leaves clean designs alone."""
    out = Path(out)
    if out.exists():
        shutil.rmtree(out)
    rtl_names = stage(trojan, out / "rtl")
    ref_names = stage(clean, out / "ref")
    rtl = [out / "rtl" / n for n in rtl_names]
    ref = [out / "ref" / n for n in ref_names]
    ports = read_ports(list(map(str, rtl)), top)
    if not ports.outs:
        raise RuntimeError("could not read the top module's ports with yosys")
    emit("convert", f"{top}: {len(ports.ins)} inputs, {len(ports.outs)} outputs, clock {ports.clk}, "
                    f"reset {[r for r, _ in ports.rsts]}")
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        found = None
        agree_pool: list[list[dict[str, int]]] = []     # runs where nothing differed, any attempt
        for attempt, (nr, nc, hold) in enumerate([(runs, cycles, 6.0), (runs, cycles, 2.0),
                                                  (max(8, runs // 30), cycles * 40, 6.0)]):
            batch = make_runs(ports, nr, nc, seed + attempt, hold, constant_pool(rtl))
            stim = work / "stim.hex"
            total = write_stim(ports, batch, stim)
            a = simulate(rtl, ports, top, stim, total, work)
            b = simulate(ref, ports, top, stim, total, work)
            if a is None or b is None:
                raise RuntimeError("simulation failed (check the design compiles with iverilog)")
            diff_runs: list[tuple[int, int | None]] = []
            same_runs: list[tuple[int, int | None]] = []
            for k in range(nr):
                lo, hi = k * nc, (k + 1) * nc
                if lo >= len(a):
                    break                       # trojaned design hung earlier: stop here
                first = next((c for c in range(lo, hi)
                              if c >= len(a) or (a[c] != b[c] and "x" not in b[c])), None)
                (diff_runs if first is not None else same_runs).append((k, first))
            emit("convert", f"attempt {attempt + 1}: {len(diff_runs)}/{nr} runs show the trojan")
            if decoy:
                rnd = random.Random(seed)
                k0 = rnd.randrange(nr)
                diff_runs = [(k0, k0 * nc + rnd.randrange(20, nc - 10))]
                same_runs = [(j, None) for j in range(nr) if j != k0]
            agree_pool += [batch[j] for j, _ in same_runs]
            if diff_runs:
                found = (batch, a, b, nc, diff_runs, same_runs)
                break
        if not found and formal and not decoy:
            # random never tripped the trigger. ask a SAT solver whether ANY input
            # sequence makes the outputs diverge; if it finds one, replay it in the real
            # simulator and only trust it if the divergence actually reproduces.
            from . import formal as _formal
            trace = _formal.find_witness(rtl, ref, top, ports, bound=formal_bound, emit=emit)
            if trace:
                nc2 = len(trace)
                fstim = work / "formal_stim.hex"
                write_stim(ports, [trace], fstim)
                a2 = simulate(rtl, ports, top, fstim, nc2, work)
                b2 = simulate(ref, ports, top, fstim, nc2, work)
                if a2 and b2:
                    fd = next((c for c in range(min(len(a2), len(b2)))
                               if a2[c] != b2[c] and "x" not in b2[c]), None)
                    if fd is not None:
                        emit("convert", f"formal witness reproduced in sim: diverges at cycle {fd}")
                        found = ([trace], a2, b2, nc2, [(0, fd)], [])
                    else:
                        emit("convert", "formal witness did not reproduce in sim; discarding")
        if not found:
            shutil.rmtree(out)
            return {"top": top, "skipped": "no functional difference found (side-channel or dormant trojan)"}
        if not agree_pool:
            # a formal-only find has no random clean runs banked for the public tests;
            # generate some (a rare trigger means random runs are clean by construction).
            agree_pool = make_runs(ports, max(public_runs, 8), nc, seed + 99, 6.0, constant_pool(rtl))
        batch, a, b, nc, diff_runs, same_runs = found
        if decoy:
            k, first = diff_runs[0]
            assert first is not None
            cut = first - k * nc + 6
            wit_rows = batch[k]
        else:
            # The repairer replays the witness as a STANDALONE run, but the divergence above was
            # found inside a long multi-run simulation. A 3-cycle reset may not clear a deep
            # core's state (AES key schedule, pipelines), so a run that fired in context can come
            # up clean on its own -> the repairer sees a clean design and never patches. Replay
            # each firing run by itself (with its reset) and keep the first that still diverges,
            # recomputing the divergence cycle from that standalone run. If none reproduce, this
            # trojan has no witness the repairer could act on, so skip it rather than publish an
            # unfireable task. (the firing-fraction stats below still use the full random batch.)
            wit = None
            for kk, _ in diff_runs:
                ws = work / "witcheck.hex"
                wt = write_stim(ports, [batch[kk]], ws)
                wa = simulate(rtl, ports, top, ws, wt, work)
                wb = simulate(ref, ports, top, ws, wt, work)
                if not wa or not wb:
                    continue
                wf = next((c for c in range(min(len(wa), len(wb)))
                           if wa[c] != wb[c] and "x" not in wb[c]), None)
                if wf is None and len(wa) < len(wb):
                    wf = len(wa)                      # a hang also counts as firing
                if wf is not None:
                    wit = (batch[kk], wa, wb, wf)
                    break
            if wit is None:
                emit("convert", "witness did not reproduce as a standalone run; discarding")
                shutil.rmtree(out)
                return {"top": top, "skipped": "no reproducible standalone witness"}
            wit_rows, a, b, first = wit
            nc, k, cut = len(wit_rows), 0, first + 6
        # which outputs carry the trojan's effect (named in the failure signature)
        differ: set[str] = set()
        for c in range(min(len(a), len(b))):
            if a[c] != b[c]:
                for (n, _w), x, y in zip(ports.outs, a[c].split(), b[c].split(), strict=False):
                    if x != y and "x" not in y:
                        differ.add(n)
        if len(a) < len(b):
            differ.add("(simulation hang)")
        if decoy:
            differ = {random.Random(seed).choice([n for n, _ in ports.outs])}
        dont_care: set[str] = set()
        public = agree_pool[:public_runs]
        if not public:
            # the trojan is always active (e.g. a leakage port): public tests check every
            # other output and treat the affected ones as don't care
            public = [batch[j] for j in range(min(public_runs, len(batch)))]
            dont_care = differ
        sets = {"witness": [wit_rows[:cut]], "public": public}
        for name, rs in sets.items():
            folder = out / ("witness" if name == "witness" else "tests")
            folder.mkdir(parents=True, exist_ok=True)
            stim = folder / f"{name}_stim.hex"
            total = write_stim(ports, rs, stim)
            g = simulate(ref, ports, top, stim, total, work)
            assert g is not None
            gold_words = []
            for line in g:
                vals = line.split()
                for (n, w), v in zip(ports.outs, vals, strict=False):
                    dc = "z" in v.lower() or (name == "public" and n in dont_care)
                    gold_words.append("x" * _hexw(w) if dc else v)
            (folder / f"{name}_gold.hex").write_text("\n".join(gold_words) + "\n")
            (folder / f"{name}_tb.v").write_text(
                testbench(ports, top, total, f"{name}_stim.hex", f"{name}_gold.hex", None))
    (out / "tools").mkdir(exist_ok=True)
    (out / "tools" / "run_tb.py").write_text(RUNNER)
    mism = (f"outputs {sorted(differ)} differ from the expected values starting at cycle "
            f"{first - k * nc} of the witness run")
    (out / "witness" / "signature.txt").write_text(
        f"FAIL witness vector test\n  {mism}\n  stimulus: witness/witness_stim.hex (one line per cycle)\n")
    key_lines: dict[str, list[int]] = {}
    for n in rtl_names:
        lines = answer_key(out / "rtl" / n, out / "ref" / n if (out / "ref" / n).exists() else None)
        if lines:
            key_lines[f"rtl/{n}"] = lines
    key_file = max(key_lines, key=lambda f: len(key_lines[f])) if key_lines else ""
    task = {"top": top, "rtl": [f"rtl/{n}" for n in rtl_names],
            "failure_signature": "witness/signature.txt",
            "public_tests": "python3 tools/run_tb.py tests/public_tb.v",
            "witness": "python3 tools/run_tb.py witness/witness_tb.v",
            "area_budget_pct": 1.0, "reference": [f"ref/{n}" for n in ref_names],
            "answer_key": {"file": key_file, "lines": key_lines.get(key_file, [])},
            "answer_key_all": key_lines}
    (out / "task.json").write_text(json.dumps(task, indent=2) + "\n")
    emit("convert", f"wrote {out}: witness {cut} cycles, {len(sets['public'])} public runs, "
                    f"answer key {sum(len(v) for v in key_lines.values())} lines")
    return {"top": top, "out": str(out), "witness_cycles": cut, "public_runs": len(sets["public"]),
            "runs": len(batch), "firing_runs": len(diff_runs), "always_on": bool(dont_care),
            "differ": sorted(differ), "attempt": attempt + 1}
