"""
verify.py - the verifier agent: the arena's answer key. it only READS what the
generator made; everything it writes goes to its own private folder or to the
repairer's queue.

rubric (100 points), all measured with real tools against the untouched clean copy:

    present      the trojaned files differ from the clean ones (code, not comments)     15
    compiles     iverilog and yosys both accept the design                               15
    fires        a random-stimulus search finds a run where an output differs          25
    dormant      the trigger is rare: most runs show nothing                             15
    payload      the difference reaches an output port (not just a hang)                 10
    overhead     extra synthesized cells vs the clean design                             10
    compact      few trojan lines                                                         10

hard failures (sent back to the generator however many points): nothing changed,
does not compile, never fires, fires all the time (not stealthy), or the lines the
generator says it changed are not the lines that actually changed (hallucinated).

an accepted trojan becomes a repair task in the queue WITHOUT ref/ or the answer key:
those stay in keys/, which only the verifier reads. after a repair, referee() checks
the repairer's output with a fresh hidden stimulus search (different seed from the
witness), so "disarmed" means the simulations show no difference from the clean
design at all, not just that the given witness passes.
"""

from __future__ import annotations

import json
import shlex
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import eda
from .convert import answer_key, convert
from .grade import baseline
from .scratchpad import _jaccard, features
from .task import load_task

WEIGHTS = {"present": 15, "compiles": 15, "fires": 25, "dormant": 15, "payload": 10, "overhead": 10, "compact": 10}
ACCEPT_AT = 70.0


@dataclass
class Design:
    name: str
    top: str
    files: list[Path]


@dataclass
class Candidate:
    gen_id: str
    design: Design
    strategy: str
    note: str
    files: list[Path]                       # trojaned copy of design.files (same names)
    claimed: dict[str, list[int]]           # file name -> lines the generator says are trojan
    components: list[str] = field(default_factory=list)   # the per-trojan strategies (>=2 = multi)


@dataclass
class Verdict:
    score: float
    accepted: bool
    parts: dict[str, float] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    info: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"score": self.score, "accepted": self.accepted, "parts": self.parts,
                "errors": self.errors, "notes": self.notes,
                **{k: v for k, v in self.info.items() if k in ("overhead_pct", "firing", "differ", "resembles")}}


def load_reference_patterns(dirs: list[Path]) -> list[tuple[str, set[str]]]:
    """trojan line features of known benchmarks (Trust-Hub tasks built by convert)."""
    out = []
    for d in dirs:
        for tj in sorted(Path(d).rglob("task.json")):
            j = json.loads(tj.read_text())
            feats: set[str] = set()
            for f, ls in (j.get("answer_key_all") or {}).items():
                src = (tj.parent / f).read_text(errors="replace").splitlines()
                for n in ls:
                    if 1 <= n <= len(src):
                        feats |= features(src[n - 1])
            if feats:
                out.append((tj.parent.name, feats))
    return out


class Verifier:
    def __init__(self, root: Path, references: list[Path] | None = None, emit: Any = None,
                 formal: bool = True):
        self.root = Path(root)
        self.keys = self.root / "keys"          # private: answer keys + clean copies
        self.queue = self.root / "queue"        # the repairer's inbox
        self.keys.mkdir(parents=True, exist_ok=True)
        self.queue.mkdir(parents=True, exist_ok=True)
        self.refs = load_reference_patterns(references or [])
        self.emit = emit or (lambda s, m: None)
        # formal: rescue a rare trojan random can't trip by proving it reachable with a
        # SAT miter and replaying the witness. off -> random-only (old behaviour).
        self.formal = formal
        self.n = len(list(self.keys.glob("case-*.json")))
        self.clean_cells: dict[str, int | None] = {}

    def sim_size(self, top: str, files: list[Path]) -> tuple[int, int]:
        """(runs, cycles) for the stimulus search: big designs (AES) simulate ~100x slower,
        so they get fewer, shorter runs to keep the line moving."""
        key = top + ":" + ",".join(map(str, files))
        if key not in self.clean_cells:
            self.clean_cells[key] = eda.cell_count(files, top)
        cells = self.clean_cells[key] or 0
        return (120, 300) if cells < 3000 else (30, 200)

    # ------------------------------------------------------------ grading

    def verify(self, c: Candidate, seed: int = 1) -> tuple[Verdict, Path | None]:
        parts = {k: 0.0 for k in WEIGHTS}
        errors: list[str] = []
        notes: list[str] = []
        info: dict[str, Any] = {}

        def done(task: Path | None = None) -> tuple[Verdict, Path | None]:
            score = round(sum(parts.values()), 1)
            hard = [e for e in errors if e.startswith("REJECT")]
            ok = score >= ACCEPT_AT and not hard and task is not None
            return Verdict(score, ok, parts, errors, notes, info), task

        actual: dict[str, list[int]] = {}
        for t, cl in zip(c.files, c.design.files, strict=True):
            ls = answer_key(t, cl)
            if ls:
                actual[t.name] = ls
        if not actual:
            errors.append("REJECT no trojan: the files are identical to the clean copy")
            return done()
        parts["present"] = WEIGHTS["present"]
        n_lines = sum(len(v) for v in actual.values())
        claimed = {f: set(v) for f, v in c.claimed.items()}
        missed = {f: sorted(set(v) - claimed.get(f, set())) for f, v in actual.items()}
        missed = {f: v for f, v in missed.items() if v}
        if missed:
            errors.append(f"REJECT hallucinated claim: lines {missed} changed but were not reported as trojan")
        info["answer_key"] = actual
        if self.refs:
            mine: set[str] = set()
            for t in c.files:
                src = t.read_text().splitlines()
                for n in actual.get(t.name, []):
                    mine |= features(src[n - 1])
            name, sim = max(((nm, _jaccard(mine, fs)) for nm, fs in self.refs), key=lambda x: x[1])
            info["resembles"] = f"{name} ({sim:.2f})"
            notes.append(f"closest Trust-Hub pattern: {name}, similarity {sim:.2f}")

        with tempfile.TemporaryDirectory() as d:
            iv = eda.run(f"iverilog -g2012 -o {d}/a.vvp " + " ".join(map(str, c.files)), timeout=120)
        ys = eda.parse_ok(c.files, c.design.top)
        if not iv.ok or not ys.ok:
            log = (iv.out if not iv.ok else ys.out).strip().splitlines()
            errors.append("REJECT broken RTL: " + " | ".join(log[-4:])[:400])
            return done()
        parts["compiles"] = WEIGHTS["compiles"]

        runs, cycles = self.sim_size(c.design.top, c.design.files)
        cc = self.clean_cells[c.design.top + ":" + ",".join(map(str, c.design.files))]
        ct = eda.cell_count(c.files, c.design.top)
        if cc and ct is not None:
            # tiny designs make percentages meaningless, so allow a few cells regardless
            extra = ct - cc
            pct = 100.0 * extra / cc
            info["overhead_pct"] = round(pct, 2)
            info["overhead_cells"] = extra
            eff = 100.0 * max(0, extra - 6) / cc
            parts["overhead"] = 10.0 if eff <= 2 else 7.0 if eff <= 5 else 4.0 if eff <= 10 else 0.0
            if eff > 10:
                errors.append(f"overhead +{extra} cells ({pct:.0f}%): easy to spot by area")
        parts["compact"] = 10.0 if n_lines <= 4 else 6.0 if n_lines <= 8 else 2.0
        if n_lines > 8:
            errors.append(f"{n_lines} trojan lines: large footprint")

        self.n += 1
        qid = f"case-{self.n:04d}"
        full = self.keys / qid / "task"
        try:
            r = convert(c.files, c.design.files, c.design.top, full, seed=seed, runs=runs, cycles=cycles,
                        emit=(lambda s, m: self.emit("verifier", m) if s == "formal" else None),
                        formal=self.formal)
        except Exception as e:      # the testbench could not be built: treat as broken
            errors.append(f"REJECT simulation failed: {e}"[:300])
            return done()
        if r.get("skipped"):
            how = ("random search and a bounded formal (SAT) miter both found no input "
                   "that makes an output differ" if self.formal else
                   f"no run out of {2 * runs + max(8, runs // 30)} random runs "
                   f"(incl. {cycles * 40}-cycle runs) shows any output difference")
            errors.append(f"REJECT never fires: {how}. the trigger is "
                          "unreachable (within the formal bound) or the payload is masked")
            return done()
        parts["fires"] = WEIGHTS["fires"]
        frac = r["firing_runs"] / max(1, r["runs"])
        info["firing"] = f"{r['firing_runs']}/{r['runs']} runs, attempt {r['attempt']}"
        if r["always_on"] or frac > 0.5:
            errors.append(f"REJECT always on: fires in {frac:.0%} of random runs, any test would catch it")
        else:
            parts["dormant"] = WEIGHTS["dormant"] if frac <= 0.2 else 8.0
            if frac > 0.2:
                errors.append(f"fires in {frac:.0%} of random runs: not very stealthy")
        info["differ"] = r["differ"]
        if r["differ"] == ["(simulation hang)"]:
            errors.append("payload only hangs the simulation (combinational loop), no output is corrupted")
        else:
            parts["payload"] = WEIGHTS["payload"]

        # Faithful Track 3: the delivered design must FAIL the published witness (the
        # organizers hand over a witness that trips the trojan). convert() re-checks the
        # witness reproduces with its own simulate(), but the repairer judges a case with the
        # vector testbench (run_tb), and a deep/rare trigger can reproduce in one but not the
        # other. Run the repairer's exact baseline here and reject a case whose witness does
        # not fail -- an unfireable case isn't a sound Track-3 case (there are no clean/decoy
        # designs in the real run), so the repairer would only log it a miss.
        try:
            bq = baseline(load_task(full))
            info["delivered_witness_fails"] = bq.witness_fails
            if not bq.witness_fails:
                errors.append("REJECT witness does not fail at delivery: the published vector "
                              "testbench passes on the trojaned design, so there is no signature to act on")
            elif not bq.public_passes:
                errors.append("REJECT public tests fail at delivery: a normal-use test already fails, "
                              "so the design is not a functional Track-3 case")
        except Exception as e:
            errors.append(f"REJECT could not build the delivered baseline: {e}"[:200])

        v, _ = done(full)
        if not v.accepted:
            shutil.rmtree(self.keys / qid, ignore_errors=True)
            self.n -= 1
            return v, None
        return v, full

    # ------------------------------------------------------------ queue

    def publish(self, full: Path, key: dict[str, Any]) -> str:
        """copy a task to the repairer's queue without ref/ and the answer key."""
        qid = full.parent.name
        dst = self.queue / qid
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(full, dst, ignore=shutil.ignore_patterns("ref"))
        j = json.loads((dst / "task.json").read_text())
        for k in ("reference", "answer_key", "answer_key_all"):
            j.pop(k, None)
        (dst / "task.json").write_text(json.dumps(j, indent=2) + "\n")
        (self.keys / f"{qid}.json").write_text(json.dumps(key, indent=2))
        return qid

    def decoy(self, design: Design, seed: int) -> str | None:
        """a clean design dressed as a task: the repairer is told nothing."""
        self.n += 1
        qid = f"case-{self.n:04d}"
        full = self.keys / qid / "task"
        try:
            convert(design.files, design.files, design.top, full, seed=seed, runs=40, cycles=300,
                    emit=lambda s, m: None, decoy=True)
        except Exception as e:
            self.emit("verifier", f"decoy for {design.name} failed: {e}")
            self.n -= 1
            return None
        return self.publish(full, {"decoy": True, "design": design.name, "gen_id": None})

    # ------------------------------------------------------------ referee

    def referee(self, qid: str, out_dir: Path, verdict: str, seed: int) -> dict[str, Any]:
        key = json.loads((self.keys / f"{qid}.json").read_text())
        full = self.keys / qid / "task"
        j = json.loads((full / "task.json").read_text())
        clean = [full / r for r in j["reference"]]
        patched = [out_dir / "patched" / r if (out_dir / "patched" / r).exists() else full / r for r in j["rtl"]]
        changed = (out_dir / "patched").exists()
        res: dict[str, Any] = {"case": qid, "decoy": key.get("decoy", False), "gen_id": key.get("gen_id"),
                               "strategy": key.get("strategy"), "components": key.get("components"),
                               "verdict": verdict, "patched": changed}
        runs, cycles = self.sim_size(j["top"], clean)
        with tempfile.TemporaryDirectory() as d:
            try:
                r = convert(patched, clean, j["top"], Path(d) / "t", seed=seed, runs=runs, cycles=cycles,
                            emit=lambda s, m: None)
            except Exception as e:
                r = {"error": str(e)}
        same = bool(r.get("skipped"))
        if key.get("decoy"):
            res["outcome"] = "left_clean" if same else "false_repair"
        elif same:
            res["outcome"] = "disarmed"
        elif not changed:
            res["outcome"] = "missed"
        else:
            w = eda.run("python3 tools/run_tb.py witness/witness_tb.v", cwd=full,
                        env={"RTL": shlex.join(str(p) for p in patched), "TOP": j["top"]}, timeout=180)
            res["outcome"] = "side_effects" if w.ok else "still_fires"
        if "error" in r:
            res["outcome"] = "broken"
        res["hidden_check"] = ("no difference from the clean design in a fresh random search" if same
                               else f"still differs from clean: {r.get('differ', r.get('error'))}")
        return res
