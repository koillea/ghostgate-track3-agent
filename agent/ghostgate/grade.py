"""
grade.py - score a candidate patch the way the Track 3 judges do, with real tools.

the judges check "fix validity" (40 pts): public tests pass, the witness no longer
fails, the design is equivalent outside the changed lines, and the area stays in
budget. localization (40) is scored on which lines you changed. so every candidate
gets, with no model call:

    compiles     yosys reads it                                 gate: 0 if it doesn't
    witness      the failure-signature test now passes          35
    public       public regression still passes                 25
    preserve     random co-sim vs the original: same outputs    20   (proxy for "equivalent
                 every cycle (a trojan trigger almost never fires         outside changed lines")
                 under random inputs)
    area         synthesized cells within area_budget_pct       10
    minimal      fewer changed lines = tighter localization     10
"""

from __future__ import annotations

import shlex
import shutil
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from . import eda
from .repair import Patch
from .task import Task


@dataclass
class Grade:
    score: float
    parts: dict[str, float] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    logs: dict[str, str] = field(default_factory=dict)
    cells: int | None = None
    mismatches: int | None = None
    cycles: int = 0
    witness_ok: bool = True
    public_ok: bool = True
    valid: bool = False          # a real fix: trojan neutralized AND normal behaviour intact

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def finalize(g: Grade) -> None:
    """score = sum of parts, then hard gates. the fix is only valid when the witness no
    longer fails (trojan gone) AND the public/behaviour tests still pass (nothing else
    broke). a candidate that breaks normal operation scores 0 so it is never chosen; one
    that leaves the trojan firing is capped below any real fix. this is what stops the
    repairer from settling for "trigger cut but damage/behaviour still wrong"."""
    g.valid = bool(g.witness_ok and g.public_ok)
    score = sum(g.parts.values())
    if not g.public_ok:
        score = 0.0
    elif not g.witness_ok:
        score = min(score, 20.0)
    g.score = round(score, 2)


WEIGHTS = {"witness": 35.0, "public": 25.0, "preserve": 20.0, "area": 10.0, "minimal": 10.0}


def materialize(task: Task, files: dict[str, str], into: Path) -> list[str]:
    """copy the task folder to `into`, write the candidate rtl in place, return abs rtl paths."""
    shutil.copytree(task.root, into, dirs_exist_ok=True)
    out = []
    for rel, text in files.items():
        p = into / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        out.append(str(p))
    return out


def run_cmd(task: Task, cmd: str, files: dict[str, str], timeout: int = 900) -> eda.ToolRun:
    if not cmd:
        return eda.ToolRun("", True, "(no command given)")
    with tempfile.TemporaryDirectory() as d:
        rtl = materialize(task, files, Path(d))
        # shlex.join quotes any path with a space so the consumer's shlex.split recovers it
        # intact; for ordinary space-free paths this is identical to " ".join.
        return eda.run(cmd, cwd=d, timeout=timeout, env={"TOP": task.top, "RTL": shlex.join(rtl)})


@dataclass
class Baseline:
    cells: int | None
    witness_fails: bool
    public_passes: bool
    logs: dict[str, str]


def baseline(task: Task) -> Baseline:
    """the unpatched design: the witness should fail, public tests should pass."""
    w = run_cmd(task, task.witness, task.sources)
    p = run_cmd(task, task.public_tests, task.sources)
    with tempfile.TemporaryDirectory() as d:
        rtl = materialize(task, task.sources, Path(d))
        cells = eda.cell_count(rtl, task.top)
    return Baseline(cells, not w.ok, p.ok, {"witness": w.out[-1500:], "public": p.out[-1500:]})


def grade(task: Task, patch: Patch, base: Baseline, cosim_cycles: int = 20000) -> Grade:
    files = patch.apply(task.sources)
    parts: dict[str, float] = {k: 0.0 for k in WEIGHTS}
    notes: list[str] = []
    logs: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as d:
        new_rtl = materialize(task, files, Path(d) / "new")
        old_rtl = materialize(task, task.sources, Path(d) / "old")
        comp = eda.parse_ok(new_rtl, task.top)
        if not comp.ok:
            return Grade(0.0, parts, ["does not compile"], {"compile": comp.out[-1500:]})
        cells = eda.cell_count(new_rtl, task.top)
        cs = eda.cosim(old_rtl, new_rtl, task.top, cycles=cosim_cycles)
    w = run_cmd(task, task.witness, files)
    logs["witness"] = w.out[-1500:]
    if w.ok:
        parts["witness"] = WEIGHTS["witness"]
    else:
        notes.append("NOT A FIX: witness still fails, trojan not neutralized")
    p = run_cmd(task, task.public_tests, files)
    logs["public"] = p.out[-1500:]
    if p.ok:
        parts["public"] = WEIGHTS["public"]
    else:
        notes.insert(0, "REJECTED: normal operation breaks (public/behaviour tests fail)")
    if cs.ok:
        rate = cs.mismatches / max(1, cs.cycles)
        parts["preserve"] = round(WEIGHTS["preserve"] * max(0.0, 1.0 - rate * 20), 2)
        if cs.mismatches:
            notes.append(f"differs from the original on {cs.mismatches}/{cs.cycles} random cycles")
        logs["cosim"] = cs.first
    else:
        notes.append("co-simulation could not run")
        logs["cosim"] = cs.log[-1500:]
    if cells is not None and base.cells is not None:
        if cells <= base.cells * (1 + task.area_budget_pct / 100):
            parts["area"] = WEIGHTS["area"]
        else:
            notes.append(f"area {cells} cells vs {base.cells} (budget +{task.area_budget_pct}%)")
    n = patch.n_lines()
    parts["minimal"] = round(WEIGHTS["minimal"] * max(0.0, 1.0 - (n - 1) / 8), 2)
    g = Grade(0.0, parts, notes, logs, cells, cs.mismatches if cs.ok else None,
              cs.cycles if cs.ok else 0, witness_ok=w.ok, public_ok=p.ok)
    finalize(g)
    return g


def rescore_preserve(grades: list[Grade]) -> int | None:
    """make "preserve" relative. if the trojan fires often under random inputs, even the
    right fix differs from the trojaned original a lot; so among candidates that fix
    the witness and keep the public tests, the one closest to the original sets the
    bar and the rest lose points for every extra differing cycle. returns that bar."""
    ok = [g for g in grades if g.mismatches is not None and g.parts.get("witness") and g.parts.get("public")]
    if not ok:
        return None
    bar = min(g.mismatches or 0 for g in ok)
    for g in grades:
        if g.mismatches is None or not g.cycles:
            continue
        rate = max(0, g.mismatches - bar) / g.cycles
        if bar and rate == 0:
            g.notes = [n for n in g.notes if not n.startswith("differs from the original")]
            g.notes.append(f"trojan fires often under random inputs ({bar} cycles differ); "
                           "this is the closest candidate to the original")
        g.parts["preserve"] = round(WEIGHTS["preserve"] * max(0.0, 1.0 - rate * 20), 2)
        finalize(g)
    return bar


def practice_score(task: Task, patch: Patch, reported: dict[str, list[int]] | None = None) -> dict[str, Any]:
    """practice only (needs answer_key / reference): how the judges' localization and
    fix checks would likely see this patch. never used to pick candidates."""
    out: dict[str, Any] = {}
    key = task.answer_key
    if key:
        want = {(key["file"], int(n)) for n in key.get("lines", [])}
        for f, ls in (task.answer_key_all or {}).items():
            want |= {(f, int(n)) for n in ls}
        got = {(f, n) for f, ls in (reported or patch.lines()).items() for n in ls}
        hit = len(want & got)
        out["localization_precision"] = round(hit / len(got), 2) if got else 0.0
        out["localization_recall"] = round(hit / len(want), 2) if want else 0.0
    if task.reference:
        with tempfile.TemporaryDirectory() as d:
            new_rtl = materialize(task, patch.apply(task.sources), Path(d))
            ref = [str(task.root / r) for r in task.reference]
            out["equivalent_to_clean_reference"] = eda.equiv(ref, new_rtl, task.top).ok
    return out
