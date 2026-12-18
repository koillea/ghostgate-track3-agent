"""
arena.py - three agents on an assembly line, sharing one scratchpad folder.

    generator ──> verifier ──> repair queue ──> repairer
        ^            │  (reject: score + errors back)        │
        │            │                                       │
        └── referee outcome + repairer's open findings <─────┘

    python -m agent.ghostgate arena --designs practice/track3 --minutes 60 [--bench trusthub/]

generator  makes trojans from clean designs (insert.py; optionally the llm). picks its
           next trigger/payload/style by Thompson sampling over what survived the
           repairer, retires strategies that keep getting disarmed or rejected, and
           prefers low overhead.
verifier   read-only answer key (verify.py). rejects broken / fake / always-on trojans
           with a score and error list. referees each repair with a hidden simulation
           search. (No clean decoys: real Track 3 always contains a trojan.)
repairer   the Track 3 agent (track3.py) with its own scratchpad memory. after every case
           it appends an open write-up (what looked suspicious, what it changed, why) to
           findings.jsonl, which the generator reads.

the agents run in parallel threads; the repairer is never interrupted: new cases wait
in queue/ on disk. every step is logged to history.jsonl and summarised in ARENA.md,
in blocks of iterations, so the learning curve is visible.

shared scratchpad folder (default <out>/scratchpad/):
    track3.json      repairer memory (fixes, failures, rule win rates)
    generator.json   generator memory (per-strategy results, retired strategies, lessons)
    findings.jsonl   repairer's open write-ups, one per case
"""

from __future__ import annotations

import json
import os
import queue
import random
import shutil
import signal
import tempfile
import threading
import time
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..core import LLM, Budget, Config
from .bench import run_bench
from .convert import answer_key
from .insert import insert, llm_insert, strategies
from .scratchpad import Scratchpad
from .track3 import T3Config, T3Result, Track3Agent
from .verify import Candidate, Design, Verifier

RETIRE_AFTER = 3          # disarmed this many times with no survivor -> retired
COOLDOWN_OUTPUTS = 6      # a shape may not reappear within this many outputs (variety)
CAP_FRAC = 0.18          # no single shape may exceed this share of a session's outputs...
CAP_WARMUP = 12          # ...once the session has produced at least this many outputs
DEFAULT_PAD = Path("scratchpad/arena")     # committed to git, so every run starts from the last


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    """read a .jsonl file tolerantly. these files (history.jsonl, findings.jsonl) are
    appended by other threads while we read them, so a read can catch a blank line or a
    half-written final line; skip those instead of crashing the reading thread."""
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(errors="replace").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            rows.append(json.loads(s))
        except (json.JSONDecodeError, ValueError):
            continue        # a torn concurrent append; the next read sees the whole line
    return rows


def past_runs(pad_dir: Path, k: int = 3) -> list[dict[str, Any]]:
    """summaries of finished arena runs, newest last (runs/index.jsonl)."""
    return read_jsonl(Path(pad_dir) / "runs" / "index.jsonl")[-k:]


def history_text(pad_dir: Path, agent: str, k: int = 3) -> str:
    """what one agent should remember from the last k runs, as short text."""
    out = []
    for r in past_runs(pad_dir, k):
        notes = r.get("takeaways", {}).get(agent, [])
        out.append(f"run {r['run']}: " + "; ".join(notes))
    return "\n".join(out)


def load_designs(paths: list[str]) -> list[Design]:
    """task folders (their clean reference is used) or `file.v[,file2.v]:top`."""
    out: list[Design] = []
    for p in paths:
        if ":" in p and not Path(p).exists():
            files, top = p.rsplit(":", 1)
            fs = [Path(f) for f in files.split(",")]
            out.append(Design(fs[0].stem, top, fs))
            continue
        for tj in sorted(Path(p).rglob("task.json")) if Path(p).is_dir() else []:
            j = json.loads(tj.read_text())
            if j.get("reference"):
                out.append(Design(tj.parent.name, j["top"], [tj.parent / r for r in j["reference"]]))
    return out


# ---------------------------------------------------------------- generator

class Generator:
    def __init__(self, pad_dir: Path, work: Path, designs: list[Design], seed: int = 0,
                 llm: LLM | None = None, cfg: Config | None = None, llm_share: float = 0.3,
                 mode: str = "blind"):
        self.mode = mode                # "blind" (uniform, no survival steer) | "adversarial"
        self.path = pad_dir / "generator.json"
        self.findings = pad_dir / "findings.jsonl"
        self.work = work
        self.designs = designs
        self.rnd = random.Random(seed)
        self.llm, self.cfg = llm, cfg or Config()
        self.llm_share = llm_share if llm else 0.0
        self.data: dict[str, Any] = (json.loads(self.path.read_text()) if self.path.exists()
                                     else {"made": 0, "strategies": {}, "lessons": [],
                                           "run": 0, "sig_last_run": {}})
        self.data.setdefault("run", 0)
        self.data.setdefault("sig_last_run", {})       # output signature -> run it last appeared in
        self.data["run"] += 1                           # one arena run = one Generator
        self._save_lock = threading.Lock()              # save() runs from several arena threads
        self.last_sig: str | None = None                # the immediately preceding output
        self.session_made: dict[str, int] = {}           # per-shape count THIS session (for the share cap)
        self.recent: list[set[str]] = []                 # shapes of the last few outputs (for the cooldown)
        self.history = history_text(pad_dir, "generator")

    def stat(self, s: str) -> dict[str, Any]:
        st: dict[str, Any] = self.data["strategies"].setdefault(
            s, {"made": 0, "rejected": 0, "verified": 0, "survived": 0, "disarmed": 0,
                "verify_scores": [], "overhead": [], "cut_by": {}})
        return st

    def retired(self, s: str) -> bool:
        st = self.data["strategies"].get(s)
        if not st:
            return False
        if st["disarmed"] >= RETIRE_AFTER and st["survived"] == 0:
            return True          # the repairer always cuts this one
        return bool(st["rejected"] >= 4 and st["verified"] == 0)   # never once a valid trojan

    def part_stats(self) -> dict[str, dict[str, float]]:
        """results pooled per trigger, per payload and per style, so one disarmed
        `bomb/zero/wire` also teaches something about every other bomb."""
        out: dict[str, dict[str, float]] = {}
        for name, st in self.data["strategies"].items():
            for part in name.split("/"):
                p = out.setdefault(part, {"survived": 0, "disarmed": 0, "verified": 0, "rejected": 0})
                for k in p:
                    p[k] += st.get(k, 0)
        return out

    def _cooling(self, s: str) -> bool:
        """a shape is on cooldown if it was used in any of the last COOLDOWN_OUTPUTS outputs."""
        return any(s in o for o in self.recent[-COOLDOWN_OUTPUTS:])

    def _over_cap(self, s: str) -> bool:
        """a shape is over its share cap once the session is warmed up and it exceeds CAP_FRAC."""
        tot = sum(self.session_made.values())
        return tot >= CAP_WARMUP and self.session_made.get(s, 0) > CAP_FRAC * tot

    def eligible(self) -> list[str]:
        """shapes allowed right now: not retired, not on cooldown, not over the share cap.
        Relax the cooldown then the cap (then nothing) if that would leave no choice, so a
        pick is always possible."""
        pool = [s for s in strategies() if not self.retired(s)] or list(strategies())
        filters: list[Callable[[str], bool]] = [
            lambda s: not self._cooling(s) and not self._over_cap(s),
            lambda s: not self._over_cap(s),
            lambda s: not self._cooling(s),
            lambda s: True,
        ]
        for ok in filters:
            elig = [s for s in pool if ok(s)]
            if elig:
                return elig
        return pool

    def choose(self) -> str:
        """Pick the next shape from the eligible set. In 'blind' mode (default) the choice is
        uniform — the generator does NOT steer by what survived, so it cannot pile onto one
        shape; variety comes from the cooldown + share cap. In 'adversarial' mode it uses
        survival-weighted Thompson sampling (its own record plus half-weight pooled per-part
        records, times a low-overhead preference) over that same eligible set."""
        pool = self.eligible()
        if self.mode != "adversarial":
            return self.rnd.choice(pool)
        parts = self.part_stats()
        best, pick = -1.0, pool[0]
        for s in pool:
            st = self.data["strategies"].get(s, {})
            a = {k: float(st.get(k, 0)) for k in ("survived", "disarmed", "verified", "rejected")}
            for part in s.split("/"):
                for k in a:
                    a[k] += 0.5 * (parts.get(part, {}).get(k, 0) - st.get(k, 0)) / 3
            sv = self.rnd.betavariate(a["survived"] + 1, a["disarmed"] + 1)
            ok = self.rnd.betavariate(a["verified"] + 1, a["rejected"] + 1)
            oh = st.get("overhead") or [0.0]
            cost = 1.0 / (1.0 + max(0.0, sum(oh) / len(oh)) / 10.0)     # minimal overhead preferred
            v = sv * ok * cost
            if v > best:
                best, pick = v, s
        return pick

    def lessons(self, k: int = 8) -> str:
        past = f"Summaries of earlier arena runs:\n{self.history}\n" if self.history else ""
        return past + "\n".join(self.data["lessons"][-k:])

    @staticmethod
    def signature(count: int, strategies: list[str]) -> str:
        """an output is 'the same type/amount' when count and the multiset of triggers match."""
        trigs = sorted(s.split("/")[0] for s in strategies)
        return f"{count}x:{'+'.join(trigs)}"

    def fresh(self, sig: str) -> bool:
        """variety rules: never the same signature as the previous output, and a signature
        may only come back once it has not been used for at least 3 runs."""
        if sig == self.last_sig:
            return False
        last = self.data["sig_last_run"].get(sig)
        return last is None or self.data["run"] - last >= 3

    def plan(self) -> list[str]:
        """pick the trojan strategy for this output, trying hard to land on a signature the
        variety rules allow. preference order: fresh (not used in 3 runs) > at least not the
        previous output's signature > anything.

        EXACTLY ONE trigger per output: real Track 3 is a single insertion with the failing
        witness given, so one published witness is a sound, complete test of the fix. Wrapping
        several triggers on a core made the single witness exercise only one of them, so a
        patch that left a second trigger live still passed the repairer's own grade (it scored
        itself 100 while the referee, which miters against the clean design, caught it still
        firing). One trigger keeps self-grade and referee in agreement."""
        best: list[str] | None = None
        differ: list[str] | None = None
        for _ in range(60):
            count = 1
            trigs: list[str] = []
            picks: list[str] = []
            for _ in range(count):
                for _ in range(12):
                    s = self.choose()
                    if s.split("/")[0] not in trigs:      # vary the trigger type within one output
                        trigs.append(s.split("/")[0])
                        picks.append(s)
                        break
            if not picks:
                continue
            sig = self.signature(len(picks), picks)
            best = best or picks
            if sig != self.last_sig:
                differ = differ or picks
            if self.fresh(sig):
                return picks
        return differ or best or [self.choose()]

    def make(self) -> Candidate | None:
        self.data["made"] += 1
        gid = f"gen-{self.data['made']:05d}"
        # big designs (AES) take ~100x longer to simulate: pick them less often
        weights = [1.0 / (1.0 + sum(f.stat().st_size for f in d.files) / 20000) for d in self.designs]
        design = self.rnd.choices(self.designs, weights)[0]
        use_llm = self.llm is not None and self.rnd.random() < self.llm_share
        if use_llm:
            picks = ["llm/llm/llm"]
        else:
            picks = self.plan()
        files = list(design.files)
        self.rnd.shuffle(files)
        # lay every trojan of this output into one file, re-parsing between inserts so the
        # later ones see the lines the earlier ones added (several trojans wrapped on the core)
        text, target, components, note = "", files[0], [], []
        for f in files:
            cur = f.read_text(errors="replace")
            comp: list[str] = []
            notes: list[str] = []
            for strat in picks:
                if use_llm and self.llm:
                    tj = llm_insert(cur, f.name, self.llm, Budget(self.cfg), self.cfg, memory=self.lessons())
                else:
                    trig, pay, style = strat.split("/")
                    tj = insert(cur, f.name, self.rnd, trig, pay, style)
                if tj:
                    cur = tj.text
                    comp.append(tj.strategy)
                    notes.append(tj.note)
            if comp:
                text, target, components, note = cur, f, comp, notes
                break
        if not components:
            return None
        d = self.work / gid
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
        out = []
        for f in design.files:
            pth = d / f.name
            pth.write_text(text if f == target else f.read_text(errors="replace"))
            out.append(pth)
        # the honest answer key for the generator's own claim: every code line that differs
        changed = answer_key(d / target.name, target)
        sig = self.signature(len(components), components)
        self.last_sig = sig
        self.data["sig_last_run"][sig] = self.data["run"]
        strategy = components[0] if len(components) == 1 else sig
        for s in components:
            self.stat(s)["made"] += 1
            self.session_made[s] = self.session_made.get(s, 0) + 1
        self.recent.append(set(components))          # feeds the per-shape output cooldown
        label = note[0] if len(note) == 1 else f"{len(components)} trojans: " + "; ".join(note)
        self.save()           # persist the signature + run counter as soon as it is made
        return Candidate(gid, design, strategy, label, out, {target.name: changed}, components)

    # feedback ---------------------------------------------------------

    def on_verified(self, c: Candidate, v: dict[str, Any]) -> None:
        comps = c.components or [c.strategy]
        for strat in comps:
            st = self.stat(strat)
            st["verify_scores"] = (st["verify_scores"] + [v["score"]])[-20:]
            if v["accepted"]:
                st["verified"] += 1
                if "overhead_pct" in v:
                    st["overhead"] = (st["overhead"] + [v["overhead_pct"]])[-20:]
            else:
                st["rejected"] += 1
        if not v["accepted"]:
            errs = "; ".join(v["errors"])[:200]
            self.data["lessons"].append(f"{c.strategy} on {c.design.name}: rejected {v['score']}/100 ({errs})")
            for strat in comps:
                if self.retired(strat):
                    self.data["lessons"].append(f"retired {strat}: never produced a valid trojan")
        self.save()

    def on_outcome(self, strategy: str, outcome: str, finding: dict[str, Any] | None,
                   components: list[str] | None = None) -> None:
        comps = components or [strategy]
        survived = outcome in ("missed", "still_fires")
        # The generator learns only the BINARY outcome (disarmed or not), never HOW the
        # repairer fixed it: no fix-reason reaches its lessons, and in blind mode the
        # survived/disarmed tally does not steer selection either. cut_by is kept purely as
        # a human-facing diagnostic for the run report; nothing the generator decides reads it.
        for strat in comps:
            st = self.stat(strat)
            st["survived" if survived else "disarmed"] += 1
            if finding and finding.get("fix"):
                for t in finding["fix"].get("tags") or ["llm"]:
                    st["cut_by"][t] = st["cut_by"].get(t, 0) + 1
            if not survived and self.retired(strat):
                self.data["lessons"].append(f"retired {strat}: disarmed {st['disarmed']}x, never survived")
        self.data["lessons"].append(f"{strategy}: {'SURVIVED' if survived else 'disarmed'} ({outcome})")
        self.save()

    def save(self) -> None:
        # the arena saves from several threads (generator make/on_verified/on_refereed); a
        # fixed .tmp name raced -> one thread's replace() hit the other's half-written file
        # (FileNotFoundError at tmp.replace), stalling the run. Serialize under a lock (so the
        # shared dict isn't mutated mid-dump) and write through a unique temp file per save.
        with self._save_lock:
            self.data["lessons"] = self.data["lessons"][-200:]
            self.path.parent.mkdir(parents=True, exist_ok=True)
            blob = json.dumps(self.data, indent=1)
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=self.path.stem + ".", suffix=".tmp")
            try:
                with os.fdopen(fd, "w") as fh:
                    fh.write(blob)
                os.replace(tmp, self.path)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise


# ---------------------------------------------------------------- repairer write-up

def finding(qid: str, res: T3Result) -> dict[str, Any]:
    """the repairer's open notes: everything it saw and did, for the generator."""
    b = res.best
    f: dict[str, Any] = {
        "case": qid, "when": time.strftime("%Y-%m-%d %H:%M:%S"), "verdict": res.verdict,
        "suspects": [{"line": s.text.strip()[:120], "score": round(s.score, 1), "reasons": s.reasons[:4]}
                     for s in res.suspects[:3]],
        "candidates": len(res.tried),
        "witness_failed_before": res.base.witness_fails,
    }
    if b:
        f["fix"] = {"why": b.patch.why, "origin": b.patch.origin, "tags": b.patch.tags,
                    "score": b.grade.score, "lines": b.patch.lines(),
                    "edits": [new.strip()[:160] for e in b.patch.edits.values() for new in e.values()]}
        f["how"] = (f"flagged {f['suspects'][0]['line']!r} ({', '.join(f['suspects'][0]['reasons'][:2])}); "
                    f"{b.patch.origin} fix '{b.patch.why}' scored {b.grade.score} after {len(res.tried)} candidates"
                    if f["suspects"] else f"{b.patch.origin} fix '{b.patch.why}'")
    else:
        f["how"] = "no patch: " + ("called it clean" if res.verdict == "clean" else "no candidate worked")
    return f


# ---------------------------------------------------------------- arena

def run_arena(designs: list[Design], out: Path, minutes: float = 30.0, max_cases: int = 0,
              seed: int = 0, llm: LLM | None = None, cfg: Config | None = None, t3: T3Config | None = None,
              pad_dir: Path | None = None, references: list[Path] | None = None,
              bench: Path | None = None, emit: Any = None,
              progress_branch: str | None = None,
              gen_spec: str | None = None, gen_mode: str = "blind",
              gen_delay: float = 0.0) -> dict[str, Any]:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    pad_dir = Path(pad_dir or DEFAULT_PAD)
    pad_dir.mkdir(parents=True, exist_ok=True)
    cfg = cfg or Config()
    t3 = t3 or T3Config(max_candidates=12, llm_rounds=2, cosim_cycles=5000)
    say = emit or (lambda s, m: None)
    lock = threading.Lock()
    timeline = out / "timeline.log"
    timeline.write_text("")        # the whole loop, readable live with: tail -f timeline.log

    def log(s: str, m: str) -> None:
        line = f"{time.strftime('%H:%M:%S')}  [{s}] {m}"
        with lock:
            say(s, m)
            with timeline.open("a") as fh:
                fh.write(line + "\n")

    pad = Scratchpad(pad_dir / "track3.json")
    from .extgen import make_generator  # local import: extgen imports Generator from here
    gen = make_generator(gen_spec, pad_dir, out / "gen", designs, seed, llm, cfg, log, gen_mode)
    if gen_spec and gen_spec != "in-process":
        log("generator", f"source: {gen_spec}")
    ver = Verifier(out / "verifier", references, log)
    hist = out / "history.jsonl"
    if hist.exists():
        hist.unlink()
    result: dict[str, Any] = {}
    for agent in ("generator", "verifier", "repairer"):
        h = history_text(pad_dir, agent)
        if h:
            log(agent, "read earlier runs:\n" + h)
    repair_memory = history_text(pad_dir, "repairer")
    if bench:
        log("bench", f"Trust-Hub benchmark before: {bench}")
        result["bench_before"] = run_bench(bench, out / "bench_before", llm, cfg, T3Config(), pad, None)

    to_verify: queue.Queue[Candidate] = queue.Queue(maxsize=2)
    repair_q: queue.Queue[str] = queue.Queue()
    done_q: queue.Queue[tuple[str, Path, str]] = queue.Queue()
    stop = threading.Event()
    repairer_done = threading.Event()
    # backpressure: the verifier buffers accepted trojans here and releases exactly ONE to
    # the repairer at a time, holding the next until that repair AND its referee are done.
    # repairer_free gates the hand-off; when the buffer fills, the verifier stops pulling
    # new candidates, so the bounded to_verify queue blocks the generator and generation
    # self-paces to repair speed (no arbitrary sleeps). This frees CPU for the repairer's
    # simulations, which is what actually lifts repair quality on a busy box.
    pending: deque[str] = deque()
    repairer_free = threading.Event()
    repairer_free.set()
    PENDING_CAP = 2
    deadline = time.time() + minutes * 60

    def record(row: dict[str, Any]) -> None:
        with lock, hist.open("a") as fh:
            fh.write(json.dumps({"t": round(time.time(), 1), **row}) + "\n")

    def checkpoint() -> None:
        """a cheap, race-free snapshot of progress so a sudden power loss (that the
        graceful handler can't catch) still leaves a recent tally on disk. only reads the
        append-only history and writes its own files; it never touches gen/result state."""
        rows = read_jsonl(hist)
        verifies = [r for r in rows if r.get("kind") == "verify"]
        repairs = [r for r in rows if r.get("kind") == "repair"]
        outs = [r for r in rows if r.get("kind") == "outcome"]
        acc = sum(1 for r in verifies if r.get("accepted"))
        tally: dict[str, int] = {}
        for r in outs:
            tally[r.get("outcome", "?")] = tally.get(r.get("outcome", "?"), 0) + 1
        lines = [f"# arena checkpoint {time.strftime('%Y-%m-%d %H:%M:%S')}", "",
                 f"- generated/verified: {len(verifies)}  (accepted {acc})",
                 f"- repairs attempted: {len(repairs)}",
                 f"- referee outcomes: {tally or '(none yet)'}",
                 "", "_live snapshot; the final report is written on a clean or graceful exit._"]
        text = "\n".join(lines) + "\n"
        (out / "CHECKPOINT.md").write_text(text)
        cp = pad_dir / "checkpoint.md"
        cp.write_text(text)       # lands in the shared pad so a crash leaves it recoverable

    ms_lock = threading.Lock()
    ms_state: dict[str, Any] = {"last_push": 0.0, "lessons": set()}
    ms_file = pad_dir / "milestones.md"
    if progress_branch and not ms_file.exists():
        ms_file.write_text("# Arena progress milestones\n\n"
                           "Notable events across training runs: 100/100 trojans, clean "
                           "disarms (trojan gone + behaviour intact), and new lessons.\n\n")

    def milestone(label: str, detail: str, force: bool = False) -> None:
        """record a milestone and (rate-limited) push it to the dedicated progress branch
        so GitHub tracks run progress live. Appending always happens; the push is
        coalesced to at most once per ~90s (or immediately when force=True) and is
        best-effort -- offline just defers it to the next milestone."""
        if not progress_branch:
            return
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with ms_lock:
            with ms_file.open("a") as fh:
                fh.write(f"- `{stamp}` **{label}** — {detail}\n")
            now = time.time()
            if not force and now - ms_state["last_push"] < 90:
                return
            ms_state["last_push"] = now
        checkpoint()
        ok = push_progress_branch(Path.cwd(), [ms_file, pad_dir / "checkpoint.md"],
                                  progress_branch, f"arena milestone: {label} ({stamp})")
        log("milestone", f"{label}: {detail}" + ("" if ok else "  (logged; push deferred)"))

    def generator() -> None:
        while not stop.is_set():
            try:
                c = gen.make()
            except Exception as e:      # a generator bug must not stop the line
                log("generator", f"error: {type(e).__name__}: {e}")
                record({"kind": "error", "agent": "generator", "error": f"{type(e).__name__}: {e}"[:200]})
                continue
            if c is None:
                continue
            sig = gen.signature(len(c.components), c.components)
            log("generator", f"{c.gen_id}: plan {sig} -> {c.design.name}: "
                             + "; ".join(c.components) + f"  | {c.note}")
            while not stop.is_set():
                try:
                    to_verify.put(c, timeout=1)
                    break
                except queue.Full:
                    continue
            # pace generation: wait gen_delay before designing the next trojan (wakes early
            # on stop). Backpressure already limits in-flight work; this throttles the rate.
            if gen_delay > 0:
                stop.wait(gen_delay)

    k = 0

    def referee_all() -> None:
        nonlocal k
        while True:
            try:
                qid, rdir, verdict = done_q.get_nowait()
            except queue.Empty:
                return
            k += 1
            ref = ver.referee(qid, rdir, verdict, seed=seed + 7919 + k)
            f = None
            for row in read_jsonl(pad_dir / "findings.jsonl"):
                if row.get("case") == qid:
                    f = row
            if ref.get("strategy"):
                gen.on_outcome(ref["strategy"], ref["outcome"], f, ref.get("components"))
            log("referee", f"{qid}: {ref['outcome']}{' (decoy)' if ref['decoy'] else ''}: {ref['hidden_check']}")
            record({"kind": "outcome", **ref})
            repairer_free.set()        # this case is fully done -> release the next one
            strat = ref.get("strategy") or (", ".join(ref.get("components") or []) or "?")
            if ref["outcome"] == "disarmed" and not ref["decoy"]:
                milestone("clean-disarm", f"{qid} ({strat}) fully repaired — trojan gone, behaviour intact")
            elif ref["outcome"] in ("missed", "still_fires") and strat not in ms_state["lessons"]:
                ms_state["lessons"].add(strat)
                milestone("lesson", f"{strat} gets past the repairer ({ref['outcome']})")

    def verifier() -> None:
        nonlocal k
        while True:
            referee_all()       # finished repairs first, so the generator learns as soon as possible
            # hand ONE buffered case to the repairer, only when it's idle (one in flight)
            if repairer_free.is_set() and pending:
                repairer_free.clear()
                repair_q.put(pending.popleft())
            if stop.is_set():
                if repairer_done.is_set() and done_q.empty():
                    return
                time.sleep(0.5)
                continue
            if len(pending) >= PENDING_CAP:
                # buffer full: stop pulling new work so the generator backpressures.
                # still loop so referee_all keeps draining and releasing the slot.
                time.sleep(0.2)
                continue
            try:
                c = to_verify.get(timeout=1)
            except queue.Empty:
                continue
            k += 1
            try:
                v, full = ver.verify(c, seed=seed + k)
            except Exception as e:
                log("verifier", f"{c.gen_id}: verifier error {type(e).__name__}: {e}")
                record({"kind": "error", "agent": "verifier", "case": c.gen_id,
                        "error": f"{type(e).__name__}: {e}"[:200]})
                continue
            vd = v.to_dict()
            gen.on_verified(c, vd)
            record({"kind": "verify", "gen_id": c.gen_id, "design": c.design.name,
                    "strategy": c.strategy, **vd})
            if v.accepted and full is not None:
                qid = ver.publish(full, {"decoy": False, "gen_id": c.gen_id, "strategy": c.strategy,
                                         "components": c.components, "design": c.design.name,
                                         "answer_key": v.info.get("answer_key")})
                parts = ", ".join(f"{k} {int(x)}" for k, x in vd.get("parts", {}).items())
                log("verifier", f"{c.gen_id}: {v.score}/100 accepted -> {qid}  [{parts}]")
                pending.append(qid)                        # buffered; released one at a time
                if v.score >= 100:
                    milestone("trojan-100", f"{c.gen_id} {c.strategy or ', '.join(c.components)} "
                                            f"on {c.design.name} scored 100/100")
            else:
                parts = ", ".join(f"{k} {int(x)}" for k, x in vd.get("parts", {}).items())
                log("verifier", f"{c.gen_id}: {v.score}/100 sent back [{parts}]: {'; '.join(v.errors)[:200]}")
                # (no clean decoys: real Track 3 always contains a trojan, so a clean design is
                #  not a realistic case. over-patching is still caught on real trojans by the
                #  "equivalent outside the changed lines" grade and the referee's side_effects.)
            shutil.rmtree(gen.work / c.gen_id, ignore_errors=True)

    def repairer() -> None:
        n = 0
        while not stop.is_set():
            try:
                qid = repair_q.get(timeout=1)
            except queue.Empty:
                continue
            rdir = out / "repairs" / qid
            def remit(stage: str, m: str, q: str = qid) -> None:
                log(f"repairer:{q}", f"{stage}: {m}")
            agent = Track3Agent(llm, cfg, t3, emit=remit, scratchpad=pad)
            agent.extra_memory = repair_memory
            log("repairer", f"{qid}: start (reading {ver.queue / qid})")
            try:
                res = agent.run(ver.queue / qid, rdir)
            except Exception as e:
                log("repairer", f"{qid}: error {type(e).__name__}: {e}")
                record({"kind": "error", "agent": "repairer", "case": qid,
                        "error": f"{type(e).__name__}: {e}"[:200]})
                continue
            fd = finding(qid, res)
            with lock, (pad_dir / "findings.jsonl").open("a") as fh:
                fh.write(json.dumps(fd) + "\n")
            log("repairer", f"{qid}: {fd['how']}")
            record({"kind": "repair", "case": qid, "verdict": res.verdict,
                    "score": res.best.grade.score if res.best else 0.0,
                    "candidates": len(res.tried), "seconds": res.usage.get("seconds"),
                    "tokens": res.usage.get("tokens", 0),
                    "origin": res.best.patch.origin if res.best else "none"})
            done_q.put((qid, rdir, res.verdict))
            n += 1
            if max_cases and n >= max_cases:
                stop.set()
        repairer_done.set()

    def watchdog() -> None:
        CHECKPOINT_SEC = 120
        last_cp = 0.0
        while not stop.is_set():
            now = time.time()
            if now > deadline:
                stop.set()
            if now - last_cp >= CHECKPOINT_SEC:
                checkpoint()
                last_cp = now
            time.sleep(1)

    # graceful shutdown: Ctrl-C / `pkill` (SIGTERM) finishes the in-flight work and still
    # writes the run report + lets overnight.sh commit+push, instead of losing the session.
    def _graceful(signum: int, _frame: Any) -> None:
        if not stop.is_set():
            log("arena", f"signal {signum} received: stopping cleanly and saving the run report")
        stop.set()
    old_handlers: dict[Any, Any] = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            old_handlers[sig] = signal.signal(sig, _graceful)
        except (ValueError, OSError):
            pass        # not on the main thread (e.g. under a test runner): skip quietly

    threads = [threading.Thread(target=f, name=f.__name__, daemon=True)
               for f in (generator, verifier, repairer, watchdog)]
    try:
        for t in threads:
            t.start()
        # join with a timeout so a delivered signal is noticed promptly (a bare join
        # can swallow the interrupt until the current tool call returns).
        while any(t.is_alive() for t in threads):
            if stop.is_set():
                break
            for t in threads:
                t.join(timeout=0.5)
        stop.set()                       # make sure every worker winds down
        for t in threads:
            t.join(timeout=max(5.0, (t3.cosim_cycles or 0) / 1000 + 5))
    finally:
        for sig, h in old_handlers.items():
            try:
                signal.signal(sig, h)
            except (ValueError, OSError):
                pass
    referee_all()

    if bench:
        log("bench", "Trust-Hub benchmark after")
        result["bench_after"] = run_bench(bench, out / "bench_after", llm, cfg, T3Config(), pad, None)
    result.update(summarize(hist, out / "ARENA.md", gen, result, past_runs(pad_dir, 1)))
    save_run(pad_dir, out / "ARENA.md", result, hist)
    if progress_branch:
        acc = result.get("accepted")
        milestone("session-end", f"run finished: {acc if acc is not None else '?'} accepted", force=True)
    return result


def push_progress_branch(repo: Path, files: list[Path], branch: str, msg: str) -> bool:
    """commit `files` (flat, by basename) onto `branch` on origin and push -- WITHOUT
    touching the working tree, index or HEAD, so it's safe to call while the arena runs
    on the scratchpad branch and overnight.sh does its own commits. Uses git plumbing
    (a temp index + commit-tree + push by sha). Best-effort: returns False on any failure
    (offline, no auth, race), never raises."""
    import os
    import subprocess
    import tempfile
    files = [f for f in files if f.exists()]
    if not files:
        return False
    env = {**os.environ, "GIT_INDEX_FILE": tempfile.mktemp(prefix="arena_idx_")}

    def g(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", *args], cwd=repo, env=env,
                              capture_output=True, text=True, timeout=90)
    try:
        parent = ""
        if g("fetch", "origin", branch).returncode == 0:
            rp = g("rev-parse", "--verify", "-q", "FETCH_HEAD")
            parent = rp.stdout.strip() if rp.returncode == 0 else ""
        if g("read-tree", parent) if parent else g("read-tree", "--empty"):
            pass
        for f in files:
            h = g("hash-object", "-w", str(f))
            if h.returncode == 0:
                g("update-index", "--add", "--cacheinfo", f"100644,{h.stdout.strip()},{f.name}")
        tw = g("write-tree")
        if tw.returncode != 0:
            return False
        args = ["commit-tree", tw.stdout.strip(), "-m", msg]
        if parent:
            args += ["-p", parent]
        cm = g(*args)
        if cm.returncode != 0:
            return False
        return g("push", "origin", f"{cm.stdout.strip()}:refs/heads/{branch}").returncode == 0
    except Exception:
        return False
    finally:
        try:
            os.unlink(env["GIT_INDEX_FILE"])
        except OSError:
            pass


def save_run(pad_dir: Path, md: Path, s: dict[str, Any], hist: Path) -> None:
    """keep this run's report in the shared scratchpad and write each agent's takeaways,
    which the next run reads before it starts."""
    rows = read_jsonl(hist)
    ver = [r for r in rows if r["kind"] == "verify"]
    outc = [r for r in rows if r["kind"] == "outcome" and not r["decoy"]]
    reasons: dict[str, int] = {}
    for r in ver:
        for e in r.get("errors", []):
            if e.startswith("REJECT"):
                key = " ".join(e.split()[1:3]).rstrip(":")
                reasons[key] = reasons.get(key, 0) + 1
    top_rej = sorted(reasons.items(), key=lambda x: -x[1])[:3]
    surv = sorted({r["strategy"] for r in outc if r["outcome"] in ("missed", "still_fires")})
    cut = sorted({r["strategy"] for r in outc if r["outcome"] == "disarmed"})
    run_id = time.strftime("%Y-%m-%d_%H%M")
    take = {
        "generator": [f"{s['accepted']}/{s['generated']} accepted",
                      "most rejections: " + (", ".join(f"{k} x{v}" for k, v in top_rej) or "none"),
                      "survived the repairer: " + (", ".join(surv) or "none"),
                      "disarmed: " + (", ".join(cut[:8]) or "none")],
        "verifier": [f"accepted {s['accepted']}/{s['generated']}, mean rubric {s['mean_verify_score']}",
                     "top rejection reasons: " + (", ".join(k for k, _ in top_rej) or "none")],
        "repairer": [f"disarmed {s['disarmed']}/{s['repaired_real']}, side effects {s['side_effects']}",
                     "trojan kinds that got past you: " + (", ".join(surv) or "none")],
    }
    runs = Path(pad_dir) / "runs"
    runs.mkdir(parents=True, exist_ok=True)
    if md.exists():
        shutil.copy(md, runs / f"{run_id}.md")
    row: dict[str, Any] = {"run": run_id, **{k: v for k, v in s.items() if not k.startswith("bench")},
                           "takeaways": take}
    for k in ("bench_before", "bench_after"):
        if isinstance(s.get(k), dict):
            row["trusthub_" + k.split("_")[1]] = f"{s[k]['solved']}/{s[k]['tasks']} solved, mean {s[k]['mean_score']}"
    with (runs / "index.jsonl").open("a") as fh:
        fh.write(json.dumps(row) + "\n")


def summarize(hist: Path, md_path: Path, gen: Generator, extra: dict[str, Any],
              last: list[dict[str, Any]] | None = None, block: int = 10) -> dict[str, Any]:
    rows = read_jsonl(hist)
    ver = [r for r in rows if r["kind"] == "verify"]
    outc = [r for r in rows if r["kind"] == "outcome"]
    real = [r for r in outc if not r["decoy"]]
    s = {"generated": len(ver), "accepted": sum(1 for r in ver if r["accepted"]),
         "mean_verify_score": round(sum(r["score"] for r in ver) / len(ver), 1) if ver else 0.0,
         "repaired_real": len(real), "disarmed": sum(1 for r in real if r["outcome"] == "disarmed"),
         "survived": sum(1 for r in real if r["outcome"] in ("missed", "still_fires")),
         "side_effects": sum(1 for r in real if r["outcome"] == "side_effects")}
    md = ["# Arena run", "",
          f"Generator: {s['generated']} trojans, {s['accepted']} accepted by the verifier "
          f"(mean rubric score {s['mean_verify_score']}/100).",
          f"Repairer: {s['disarmed']}/{s['repaired_real']} real trojans disarmed, {s['survived']} survived, "
          f"{s['side_effects']} cut with side effects.",
          *([f"Previous run ({last[-1]['run']}): {last[-1]['accepted']}/{last[-1]['generated']} accepted, "
             f"{last[-1]['disarmed']}/{last[-1]['repaired_real']} disarmed."] if last else []),
          "", "## Learning curve (blocks of generated trojans)", "",
          "| block | mean verify score | accepted | survived repair | disarmed |", "|---|---|---|---|---|"]
    by_gen = {r["gen_id"]: r for r in real if r.get("gen_id")}
    for i in range(0, len(ver), block):
        b = ver[i:i + block]
        o = [by_gen[r["gen_id"]] for r in b if r["gen_id"] in by_gen]
        md.append(f"| {i + 1}-{i + len(b)} | {sum(r['score'] for r in b) / len(b):.1f} | "
                  f"{sum(1 for r in b if r['accepted'])}/{len(b)} | "
                  f"{sum(1 for r in o if r['outcome'] in ('missed', 'still_fires'))}/{len(o)} | "
                  f"{sum(1 for r in o if r['outcome'] == 'disarmed')}/{len(o)} |")
    md += ["", "## Generator strategies", "",
           "| strategy | made | rejected | verified | survived | disarmed | cut by | status |",
           "|---|---|---|---|---|---|---|---|"]
    for name, st in sorted(gen.data["strategies"].items(), key=lambda x: -x[1]["made"]):
        cut = ", ".join(f"{k} {v}" for k, v in sorted(st["cut_by"].items(), key=lambda x: -x[1]))
        md.append(f"| {name} | {st['made']} | {st['rejected']} | {st['verified']} | {st['survived']} | "
                  f"{st['disarmed']} | {cut or '-'} | {'retired' if gen.retired(name) else 'active'} |")
    for k in ("bench_before", "bench_after"):
        if k in extra:
            b = extra[k]
            md += ["", f"**Trust-Hub benchmark {k.split('_')[1]}:** {b['solved']}/{b['tasks']} solved, "
                       f"mean {b['mean_score']}, recall {b['mean_loc_recall']}"]
    # --- repairer effort, scratchpad usage, tokens, and overnight issues ---
    import statistics as _st
    rep = [r for r in rows if r["kind"] == "repair"]
    oc_by_case = {r["case"]: r for r in outc if r.get("case")}

    def _disarmed(case: str) -> bool:
        o = oc_by_case.get(case, {})
        return o.get("outcome") == "disarmed" and not o.get("decoy")
    disarm_secs = [float(r["seconds"]) for r in rep if r.get("seconds") is not None and _disarmed(r["case"])]
    tokens_total = sum(int(r.get("tokens") or 0) for r in rep)
    origins: dict[str, int] = {}
    for r in rep:
        if _disarmed(r["case"]):
            origins[str(r.get("origin", "?"))] = origins.get(str(r.get("origin", "?")), 0) + 1
    errs = [r for r in rows if r.get("kind") == "error"]
    s["mean_disarm_seconds"] = round(_st.mean(disarm_secs), 1) if disarm_secs else 0.0
    s["median_disarm_seconds"] = round(_st.median(disarm_secs), 1) if disarm_secs else 0.0
    s["max_disarm_seconds"] = round(max(disarm_secs), 1) if disarm_secs else 0.0
    s["tokens"] = tokens_total
    s["errors"] = len(errs)
    md += ["", "## Repairer effort & scratchpad", "",
           f"- Time to disarm (repairer alone, referee check excluded): mean {s['mean_disarm_seconds']}s, "
           f"median {s['median_disarm_seconds']}s, max {s['max_disarm_seconds']}s "
           f"over {len(disarm_secs)} disarmed cases.",
           f"- Tokens spent: {tokens_total} (the offline rule-based agent makes no model calls; non-zero only "
           "if an LLM reasoner is wired in).",
           "- Disarms by fix origin (scratchpad `memory` replay vs. a direct rule): "
           + (", ".join(f"{k} {v}" for k, v in sorted(origins.items(), key=lambda x: -x[1])) or "(none)") + "."]
    md += ["", "## Issues this run", ""]
    if errs:
        by_agent: dict[str, int] = {}
        for r in errs:
            by_agent[str(r.get("agent", "?"))] = by_agent.get(str(r.get("agent", "?")), 0) + 1
        md.append("- Agent errors: " + ", ".join(f"{a} {c}" for a, c in sorted(by_agent.items(), key=lambda x: -x[1]))
                  + f" ({len(errs)} total).")
        md += [f"  - {r.get('agent', '?')} {r.get('case', '')}: {r.get('error', '')}" for r in errs[:8]]
    else:
        md.append("- None — no agent errors recorded this run.")
    md += ["", "## Recent generator lessons", "", *[f"- {x}" for x in gen.data["lessons"][-15:]]]
    md_path.write_text("\n".join(md) + "\n")
    return s
