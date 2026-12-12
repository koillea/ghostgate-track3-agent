"""Formal fire-check for the verifier.

Random stimulus can only *find* a trojan whose trigger it happens to hit. A rare
trigger (a wide AND of specific bits, a long two-step sequence, a deep time bomb)
can be perfectly real yet invisible to a random search within its budget -- and
then the verifier has no firing input, so it cannot build a failure signature and
the trojan is thrown out as "never fires." That caps how stealthy the generator is
allowed to be.

This module closes that gap with a bounded formal search. It builds an equivalence
*miter* of the trojaned design against the clean reference (trojaned XOR clean ->
`trigger` is 1 on any cycle their outputs differ) and asks a SAT solver: is there an
input sequence, up to N cycles, that makes `trigger` fire? If so, the solver hands
back the exact input trace -- a witness random never found.

Design choices:
  * Black-box on purpose. The miter compares OUTPUTS, so a witness proves the payload
    actually reaches an output end-to-end, not merely that the trigger is satisfiable.
    This matches the real competition (equivalence to a reference) and never uses or
    leaks the answer key.
  * Trust, but verify. yosys's `-seq` FF model and Icarus's event simulation are not
    the same engine. A SAT trace is only ever a *candidate*; convert() must replay it
    through the real iverilog simulator and confirm the outputs genuinely differ before
    it becomes a task. A candidate that does not reproduce is discarded -- we never ship
    a witness the real simulator can't back up.
"""
from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Any

from . import eda
from .convert import Ports

RESET_CYCLES = 3        # match make_runs(): reset held active for the first few cycles


def _stash_miter(rtl: list[Path], ref: list[Path], top: str) -> str:
    """a yosys script that namespaces the two designs (so shared submodules in a
    multi-file core don't collide) and builds an equivalence miter module `miter`
    with a combinational `trigger` output that is 1 whenever the outputs differ."""
    reads_ref = "; ".join(f"read_verilog {_q(f)}" for f in ref)
    reads_rtl = "; ".join(f"read_verilog {_q(f)}" for f in rtl)
    return "; ".join([
        f"{reads_ref}", f"hierarchy -top {top}", "proc", "design -stash gold",
        f"{reads_rtl}", f"hierarchy -top {top}", "proc", "design -stash gate",
        f"design -copy-from gold -as gold {top}",
        f"design -copy-from gate -as gate {top}",
        "miter -equiv gold gate miter", "hierarchy -top miter", "flatten", "opt",
    ])


def _q(p: Path) -> str:
    return '"' + str(Path(p).resolve()) + '"'


def _reset_constraints(ports: Ports, n: int) -> list[str]:
    """hold every reset active for the first RESET_CYCLES steps and inactive after,
    so the SAT trace starts from a clean reset the Icarus testbench can reproduce."""
    cons = []
    for r, low in ports.rsts:
        active = "0" if low else "1"
        idle = "1" if low else "0"
        for step in range(1, n + 1):
            cons.append(f"-set-at {step} in_{r} {active if step <= RESET_CYCLES else idle}")
    return cons


_ROW = re.compile(r"^\s*(\d+)\s+\\(\S+)\s+(?:\d+|x)\s+([0-9a-fx]+)\s+", re.I)


def _parse_trace(out: str, ports: Ports, n: int) -> list[dict[str, int]] | None:
    """turn `sat -show-inputs` output into per-cycle {input_name: value} rows. values
    the solver left undefined (x) become 0 -- a concrete, reproducible trace."""
    want = {n_ for n_, _ in ports.ins if n_ != ports.clk}
    rows: list[dict[str, int]] = [dict() for _ in range(n)]
    seen = False
    for line in out.splitlines():
        m = _ROW.match(line)
        if not m:
            continue
        step = int(m.group(1))
        name = m.group(2)
        if not name.startswith("in_"):
            continue
        base = name[3:]
        if base not in want or not (1 <= step <= n):
            continue
        hexv = m.group(3).replace("x", "0")
        try:
            rows[step - 1][base] = int(hexv, 16)
        except ValueError:
            continue
        seen = True
    if not seen:
        return None
    for row in rows:                       # fill any unmentioned input with 0
        for nm in want:
            row.setdefault(nm, 0)
    return rows


def find_witness(rtl: list[Path], ref: list[Path], top: str, ports: Ports,
                 bound: int = 24, emit: Any = lambda s, m: None) -> list[dict[str, int]] | None:
    """search for an input trace (<= `bound` cycles) that makes the trojaned design's
    outputs diverge from the clean design. returns one run (list of per-cycle input
    rows, reset included) or None if the solver finds nothing within the bound.

    the returned trace is a CANDIDATE only -- the caller must replay it in iverilog
    and confirm the divergence before trusting it."""
    if not ports.outs:
        return None
    base = _stash_miter(rtl, ref, top)
    with tempfile.TemporaryDirectory() as d:
        script = Path(d) / "miter.ys"
        for n in range(RESET_CYCLES + 1, bound + 1):
            cons = " ".join(_reset_constraints(ports, n))
            script.write_text(
                f"{base}\n"
                f"sat -seq {n} -set-init-zero {cons} -set-at {n} trigger 1 -show-inputs\n")
            r = eda.run(f"yosys {_q(script)}", timeout=120)
            if not r.ok:
                # miter build failed (e.g. a construct yosys can't read): give up quietly
                if "ERROR" in r.out and "sat" not in r.out.lower():
                    emit("formal", f"{top}: miter unavailable, skipping formal check")
                    return None
                continue                              # no model at this depth: try deeper
            if "SAT solving finished - model found" in r.out:
                trace = _parse_trace(r.out, ports, n)
                if trace:
                    emit("formal", f"{top}: formal witness found at depth {n}")
                    return trace
    return None
