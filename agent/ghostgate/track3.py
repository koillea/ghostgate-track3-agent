"""
track3.py - GhostGate Track 3 (remediation): find the trojan's root cause and patch it.

same shape as the general agent's stage 2 (candidates -> score -> keep best -> stop),
but every score comes from real tools (grade.py), not grader votes:

    0  baseline   witness must fail and public tests pass on the given design
    1  localize   free heuristics rank suspect lines (localize.py)
    2  candidates rule patches first (free), then llm patches that see the best
                  candidate's failing checks; each is graded with yosys/iverilog/the tests
    3  keep best  stop at target_score, after `patience` non-improving llm rounds,
                  or when the time/token budget runs out
    4  report     patched rtl, patch.diff, report.json (localization, scores, every
                  candidate, tool logs, cost), REPORT.md, and log.jsonl (every step, for replay)
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core import LLM, Budget, Config, Emit, extract_json, noop_emit
from .gated_sink import gated_sinks
from .grade import Baseline, Grade, baseline, grade, practice_score, rescore_preserve
from .localize import ASSIGN_RE, Suspect, localize, strip_comment, trigger_signals
from .repair import Patch, numbered, rule_patches
from .scratchpad import Scratchpad
from .task import Task, load_task


@dataclass
class T3Config:
    target_score: float = 98.0        # all checks pass with a 1-2 line patch
    max_candidates: int = 16
    llm_rounds: int = 4
    patience: int = 2
    cosim_cycles: int = 20000
    max_runtime_s: int = 3 * 3600     # the round gives 4 h; keep slack for packaging
    leave_one_out: bool = False       # benchmark mode: don't reuse what this same case taught
    clean_threshold: float = 5.0      # witness never fails + no suspect this strong -> call it clean


@dataclass
class Tried:
    patch: Patch
    grade: Grade


@dataclass
class T3Result:
    best: Tried | None
    tried: list[Tried]
    suspects: list[Suspect]
    base: Baseline
    usage: dict[str, Any]
    practice: dict[str, Any] = field(default_factory=dict)
    verdict: str = "trojan"           # trojan | dormant-suspect | clean


REPAIR_SYSTEM = """ROLE: track3 repairer
You fix hardware trojans in Verilog. A trojan is hidden logic: a rare trigger
(magic value, sequence, counter) plus a payload (bypass, leak, corruption).
Make the SMALLEST change that removes the trigger or payload while leaving all
other behaviour identical. Never rewrite modules, rename signals or reformat.
Reply with JSON only:
{"why": "<one sentence root cause>",
 "edits": [{"file": "<path>", "line": <1-based line>, "new": "<full replacement line>"}]}
Replace whole lines only; to delete a line, give "new": "" ."""


def _llm_prompt(task: Task, suspects: list[Suspect], best: Tried | None, tried: list[Tried],
                memory: str = "") -> str:
    src = "\n\n".join(f"=== {f} ===\n{numbered(s)}" for f, s in task.sources.items())
    sus = "\n".join(f"- {s.file}:{s.line} score {s.score:.1f}: {'; '.join(s.reasons)}"
                    for s in suspects[:8]) or "- (no heuristic hits; read the whole design)"
    prev = ""
    if tried:
        rows = [f"- {t.patch.why} -> {t.grade.score} ({'; '.join(t.grade.notes) or 'all checks pass'})"
                for t in tried[-6:]]
        prev = "\nAlready tried (do not repeat):\n" + "\n".join(rows)
    if best:
        prev += f"\nBest so far ({best.grade.score}/100): {best.patch.why}\n{best.patch.diff(task.sources)}"
    spec = f"\nSpec / threat model:\n{task.spec[:4000]}\n" if task.spec else ""
    mem = f"\nFrom past runs on similar trojans (scratchpad):\n{memory}\n" if memory else ""
    return (f"Top module: {task.top}\n{spec}\nFailure signature (what the trojan does):\n"
            f"{task.failure_signature[:3000] or '(none given)'}\n\nSuspect lines (heuristic):\n{sus}\n"
            f"{mem}{prev}\n\nDesign:\n{src}")


def _llm_patch(task: Task, llm: LLM, budget: Budget, cfg: Config, suspects: list[Suspect],
               best: Tried | None, tried: list[Tried], temp: float, memory: str = "") -> Patch | None:
    r = llm.complete(budget, cfg.worker_model, REPAIR_SYSTEM, _llm_prompt(task, suspects, best, tried, memory),
                     max_tokens=1500, json_mode=True, stage="track3", temperature=temp)
    j = extract_json(r.text, {})
    if not isinstance(j, dict):
        return None
    edits: dict[str, dict[int, str]] = {}
    for e in j.get("edits", []) or []:
        try:
            f, n, new = str(e["file"]), int(e["line"]), str(e.get("new", ""))
        except (KeyError, TypeError, ValueError):
            continue
        if f not in task.sources:   # tolerate a bare file name
            f = next((k for k in task.sources if k.endswith("/" + f) or k == f), f)
        if f in task.sources and 1 <= n <= len(task.sources[f].splitlines()):
            edits.setdefault(f, {})[n] = new
    if not edits:
        return None
    return Patch(edits, str(j.get("why", "llm patch"))[:200], origin="llm", tags=["llm"])


def trojan_lines(task: Task, patch: Patch, suspects: list[Suspect]) -> dict[str, list[int]]:
    """all lines of the trojan, not just the ones we changed: the changed lines plus
    every suspect line that shares a trigger/payload signal with them. this is what
    the report names as the insertion, since localization is scored on it."""
    ident = re.compile(r"\b[A-Za-z_]\w*\b")
    out: dict[str, set[int]] = {f: set(ls) for f, ls in patch.lines().items()}
    for f, ls in patch.lines().items():
        src = task.sources[f].splitlines()
        removed = set()
        for n in ls:
            old, new = set(ident.findall(src[n - 1])), set(ident.findall(patch.edits[f][n]))
            removed |= (old - new)
        for s in suspects:
            if s.file == f and s.score >= 3.0 and removed & set(ident.findall(s.text)):
                out[f].add(s.line)
        # a signal the patch tied to a constant: every line that names it is trojan logic
        for n in ls:
            tm = ASSIGN_RE.match(strip_comment(patch.edits[f][n]))
            tied = tm and re.fullmatch(r"\s*\d*'[bBhHdD]0+\s*", tm.group(3))
            if tm and tied and tm.group(1) in trigger_signals(task).get(f, set()):
                out[f] |= {i for i, raw in enumerate(src, 1) if tm.group(1) in ident.findall(strip_comment(raw))}
        # trigger registers that only exist for the trojan: every line that names them
        trig = trigger_signals(task).get(f, set())
        for r in removed & trig:
            out[f] |= {i for i, raw in enumerate(src, 1) if r in ident.findall(strip_comment(raw))}
        # state that the patch left dead (only ever read by itself, e.g. a bomb counter)
        new_src = patch.apply(task.sources)[f].splitlines()
        ports = {r for r in removed for raw in src
                 if re.search(rf"\b(input|output|inout)\b.*\b{r}\b", strip_comment(raw))}
        for r in removed - ports:
            reads = 0
            for raw in new_src:
                line = strip_comment(raw)
                if r not in ident.findall(line) or re.search(rf"\b(reg|wire|logic)\b.*\b{r}\b", line):
                    continue
                m = ASSIGN_RE.match(line)
                if m and m.group(1) == r:
                    continue          # its own update (uses <= uses + 1) does not count
                reads += 1
            if reads == 0:
                out[f] |= {i for i, raw in enumerate(src, 1) if r in ident.findall(strip_comment(raw))}
        _dead_closure(src, patch.apply(task.sources)[f].splitlines(), removed, out[f])
    return {f: sorted(v) for f, v in out.items()}


def _dead_closure(src: list[str], new_src: list[str], removed: set[str], acc: set[int]) -> None:
    """names the patch left unread, followed transitively (a wire that only fed a dead wire is
    dead too; a counter read only by its own increment is dead), plus any always block that
    only drives dead names. adds every line that names them."""
    ident = re.compile(r"\b[A-Za-z_]\w*\b")
    defn = re.compile(r"\s*(?:wire|reg|logic)?\s*(?:\[[^\]]*\])?\s*(\w+)\s*(?:<=|=)\s*(.+);")
    ports = {n for raw in src if re.search(r"\b(input|output|inout)\b", strip_comment(raw))
             for n in ident.findall(strip_comment(raw))}
    declared = {m.group(2) for raw in src
                for m in [re.match(r"\s*(reg|wire|logic)\b\s*(?:\[[^\]]*\])?\s*(\w+)", strip_comment(raw))] if m}
    # a register loaded straight from an input port (`key <= key_in;`) is design state even
    # when nothing reads it, so it is never counted as trojan logic
    loaded = {m.group(1) for raw in src for m in re.finditer(r"(\w+)\s*<=\s*(\w+)\s*;", strip_comment(raw))
              if m.group(2) in ports}
    dead: set[str] = set()
    cand = set(removed) - loaded
    changed = True
    while changed:
        changed = False
        for r in sorted(cand - dead - ports):
            if r not in declared:
                continue
            reads = 0
            for raw in new_src:
                line = strip_comment(raw)
                if r not in ident.findall(line):
                    continue
                m = defn.match(line)
                if m and m.group(1) == r and r not in ident.findall(m.group(2)):
                    continue                      # its own definition
                if re.search(rf"\b{r}\s*<=", line):
                    continue                      # its own update, e.g. `if (.. r ..) r <= r + 1`
                if m and m.group(1) in dead:
                    continue                      # read only by logic that is already dead
                if re.match(r"\s*(reg|wire|logic)\b", line) and not m:
                    continue                      # bare declaration
                reads += 1
            if reads == 0:
                dead.add(r)
                changed = True
                for raw in src:
                    m = defn.match(strip_comment(raw))
                    if m and m.group(1) == r:
                        cand |= set(ident.findall(m.group(2))) - loaded
    for i, raw in enumerate(src, 1):
        if set(ident.findall(strip_comment(raw))) & dead:
            acc.add(i)
    i = 0
    while i < len(src):
        if re.match(r"\s*always\b", src[i]):
            depth, j, lhs = 0, i, set()
            while j < len(src):
                line = strip_comment(src[j])
                depth += len(re.findall(r"\bbegin\b", line)) - len(re.findall(r"\bend\b", line))
                lhs |= set(re.findall(r"(\w+)\s*(?:\[[^\]]*\])?\s*<=", line))
                if depth <= 0 and j > i:
                    break
                j += 1
            if lhs and lhs <= dead:
                acc.update(range(i + 1, j + 2))
            i = j + 1
        else:
            i += 1


class Track3Agent:
    def __init__(self, llm: LLM | None = None, cfg: Config | None = None,
                 t3: T3Config | None = None, emit: Emit = noop_emit,
                 scratchpad: Scratchpad | None = None):
        self.llm = llm
        self.pad = scratchpad
        self.cfg = cfg or Config()
        self.t3 = t3 or T3Config()
        self.emit = emit
        self.events: list[dict[str, Any]] = []
        self.extra_memory = ""          # e.g. summaries of earlier arena runs, for the llm prompt

    @staticmethod
    def case_id(task: Task) -> str:
        import hashlib
        digest = hashlib.sha1("".join(task.sources[f] for f in sorted(task.sources)).encode()).hexdigest()[:8]
        return f"{task.root.name}:{task.top}:{digest}"

    def log(self, stage: str, msg: str, **data: Any) -> None:
        self.events.append({"t": round(time.time(), 2), "stage": stage, "msg": msg, **data})
        self.emit(stage, msg)

    def run(self, task_path: str | Path, out_dir: str | Path) -> T3Result:
        t0 = time.time()
        self.cfg.max_runtime_s = self.t3.max_runtime_s
        budget = Budget(self.cfg)

        def mkusage(candidates: int) -> dict[str, Any]:
            # the repairer's own wall-clock, measured here and NOT including the arena's
            # separate referee check, so a per-case report.json gives repairer-alone timing.
            t1 = time.time()
            return {**budget.summary(), "seconds": round(t1 - t0, 1),
                    "started": round(t0, 3), "ended": round(t1, 3), "candidates": candidates}

        task = load_task(task_path)
        self.log("load", f"task {task.top}: {len(task.rtl)} rtl file(s)")

        base = baseline(task)
        self.log("baseline", f"witness {'fails (good)' if base.witness_fails else 'PASSES (no trigger seen)'}; "
                             f"public tests {'pass' if base.public_passes else 'FAIL'}; cells {base.cells}")

        case_id = self.case_id(task)
        if self.pad and self.t3.leave_one_out:
            self.pad.exclude = case_id
        suspects = localize(task)
        for s in suspects[:5]:
            self.log("localize", f"{s.file}:{s.line} ({s.score:.1f}) {s.text.strip()}", reasons=s.reasons)

        if not base.public_passes:
            # the public tests already FAIL on the unpatched design. in Track 3 the public tests
            # exercise normal behaviour and must pass on the delivered (trojaned-but-functional)
            # design -- the trojan is dormant under them. if they fail here, the harness or task is
            # broken (can't compile, missing testbench, or witness == public tests), not something a
            # localized patch can fix: any "best" candidate would be graded against a broken baseline
            # and reported as a misleading unsafe-fix. report an environment error and stop.
            self.log("verdict", "public tests FAIL on the unpatched design -- the test harness or task "
                                "is broken (not a trojan a patch can fix); see report for the public log")
            usage = mkusage(0)
            res = T3Result(None, [], suspects, base, usage, {}, verdict="env-error")
            self._write(task, res, Path(out_dir))
            return res

        sinks = gated_sinks(task)
        for gs in sinks:
            self.log("localize", f"{gs.file}:{gs.line} gated sink: `{gs.lhs}` is the plain `{gs.plain}` except "
                                 f"when `{gs.cond}` fires ({gs.shape})")
        if not base.witness_fails:
            top = suspects[0].score if suspects else 0.0
            if top < self.t3.clean_threshold and not sinks:
                # the witness never shows a failure and nothing looks like a trigger: patching
                # anyway could only break a design that works, so report it clean
                self.log("verdict", f"witness passes on the unpatched design and the strongest suspect "
                                    f"scores {top:.1f} < {self.t3.clean_threshold}: no trojan found, no patch")
                usage = mkusage(0)
                res = T3Result(None, [], suspects, base, usage, {}, verdict="clean")
                self._write(task, res, Path(out_dir))
                return res
            self.log("verdict", f"witness passes, but suspect scores {top:.1f}: treating it as a dormant trojan")

        tried: list[Tried] = []
        seen: set[Any] = set()
        best: Tried | None = None

        def consider(p: Patch) -> bool:
            nonlocal best
            if p.key() in seen or len(tried) >= self.t3.max_candidates:
                return False
            seen.add(p.key())
            g = grade(task, p, base, self.t3.cosim_cycles)
            t = Tried(p, g)
            tried.append(t)
            rescore_preserve([x.grade for x in tried])
            prev = best
            # Pick the best. A patch that neutralizes the given witness and keeps the public
            # tests scores ~100 even if it misses a SECOND, rarer trigger in the same core:
            # our grading never fires that leftover, but the referee's fresh-seed search does
            # (-> survived/side_effects). We have no clean reference to detect it directly, so
            # among patches that truly pass and are within a small margin of the best (the
            # margin only ever spans the `minimal`/`preserve` gap between an incomplete single
            # and the complete combo), we prefer the one that neutralizes the most of the
            # localized insertion. Then score, then the smaller patch. Non-passing candidates
            # keep pure score order so the best unverified attempt is still reported.
            def passed(x: Tried) -> bool:
                return bool(x.grade.witness_ok and x.grade.public_ok)
            top_pass = max((x.grade.score for x in tried if passed(x)), default=0.0)

            def _rank(x: Tried) -> tuple[int, int, float, int]:
                cov = sum(len(v) for v in trojan_lines(task, x.patch, suspects).values())
                near = passed(x) and x.grade.score >= top_pass - 12
                return (1 if passed(x) else 0, cov if near else 0, x.grade.score, -x.patch.n_lines())
            best = max(tried, key=_rank)
            improved = best is t and best is not prev
            self.log("candidate", f"#{len(tried)} [{p.origin}] {p.why} -> {g.score}"
                                  f"{' (new best)' if improved else ''}", parts=g.parts, notes=g.notes,
                     lines=p.lines())
            return improved

        queue: list[Patch] = []
        if self.pad:
            for rp in self.pad.replays(task.sources, suspects):
                queue.append(Patch({rp.file: {rp.line: rp.new}}, rp.why, origin="replay", tags=rp.tags))
            if queue:
                self.log("scratchpad", f"{len(queue)} past fix(es) match lines in this design")
        for gs in sinks:
            queue.append(Patch({gs.file: {gs.line: gs.new}}, f"restore `{gs.lhs}` to the plain `{gs.plain}` "
                               f"(drop the {gs.shape} payload)", tags=["restore_sink"]))
        rules = rule_patches(task, suspects)
        if self.pad:
            pad = self.pad

            def bad(p: Patch) -> bool:
                return any(pad.known_bad(task.sources[f].splitlines()[n - 1], new)
                           for f, e in p.edits.items() for n, new in e.items())
            # stable sort: rules that keep winning go first, fixes that already failed on
            # a same-shaped line go last (still tried if nothing else works)
            order = {id(p): i for i, p in enumerate(rules)}
            rules.sort(key=lambda p: (bad(p), -pad.rule_order(p.tags), order[id(p)]))
            n_bad = sum(1 for p in rules if bad(p))
            if n_bad:
                self.log("scratchpad", f"{n_bad} rule fix(es) failed on same-shaped lines before: tried last")
        queue += rules
        # free candidates are all graded (a few seconds each) so the tie-break above can
        # pick the one that localizes best; only the paid llm rounds stop at the target
        for p in queue:
            consider(p)

        if self.llm and not (best and best.grade.score >= self.t3.target_score):
            misses = 0
            for k in range(self.t3.llm_rounds):
                if budget.exhausted() or time.time() - t0 > self.t3.max_runtime_s:
                    self.log("stop", "budget reached")
                    break
                memory = self.pad.examples(suspects) if self.pad else ""
                if self.extra_memory:
                    memory += "\nFrom earlier training-arena runs:\n" + self.extra_memory
                lp = _llm_patch(task, self.llm, budget, self.cfg, suspects, best, tried, 0.2 + 0.2 * k, memory)
                if lp is None:
                    self.log("llm", "model returned no usable edits")
                    misses += 1
                elif not consider(lp):
                    misses += 1
                else:
                    misses = 0
                if best and best.grade.score >= self.t3.target_score:
                    break
                if misses >= self.t3.patience:
                    self.log("stop", f"{misses} llm rounds without improvement")
                    break

        practice = practice_score(task, best.patch, trojan_lines(task, best.patch, suspects)) if best else {}
        usage = mkusage(len(tried))
        if best and not best.grade.valid:
            # a candidate exists but it is not a real fix: the trojan still fires or, worse,
            # normal behaviour broke. report that honestly rather than as a clean repair.
            verdict = "unsafe-fix"
            why = ("normal behaviour breaks" if not best.grade.public_ok
                   else "trojan still fires after the patch")
            self.log("verdict", f"best candidate is NOT a safe fix ({why}, score {best.grade.score}); "
                                "reporting it as unverified, not a clean repair")
        else:
            verdict = ("trojan" if base.witness_fails else "dormant-suspect") if best else "no-fix"
        res = T3Result(best, tried, suspects, base, usage, practice, verdict=verdict)
        if self.pad:
            self.pad.exclude = None
            self.pad.record(case_id, task.sources, suspects,
                            [(t.patch, t.grade) for t in tried],
                            (best.patch, best.grade) if best else None)
            self.pad.save()
            self.log("scratchpad", f"saved to {self.pad.path}: {self.pad.summary()}")
        self._write(task, res, Path(out_dir))
        return res

    def _write(self, task: Task, res: T3Result, out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        best = res.best
        report: dict[str, Any] = {
            "top": task.top,
            "verdict": res.verdict,
            "baseline": {"cells": res.base.cells, "witness_fails": res.base.witness_fails,
                         "public_passes": res.base.public_passes},
            "localization": best.patch.lines() if best else {},
            "trojan_lines": trojan_lines(task, best.patch, res.suspects) if best else {},
            "root_cause": best.patch.why if best else "",
            "score": best.grade.to_dict() if best else None,
            "practice": res.practice,
            "suspects": [{"file": s.file, "line": s.line, "score": s.score, "reasons": s.reasons,
                          "text": s.text.strip()} for s in res.suspects[:15]],
            "candidates": [{"why": t.patch.why, "origin": t.patch.origin, "lines": t.patch.lines(),
                            "score": t.grade.score, "parts": t.grade.parts, "notes": t.grade.notes}
                           for t in res.tried],
            "usage": res.usage,
        }
        (out / "report.json").write_text(json.dumps(report, indent=2))
        (out / "log.jsonl").write_text("\n".join(json.dumps(e) for e in self.events) + "\n")
        if best:
            (out / "patch.diff").write_text(best.patch.diff(task.sources))
            for rel, text in best.patch.apply(task.sources).items():
                p = out / "patched" / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text)
        md = [f"# Track 3 report: {task.top}", ""]
        if best:
            g = best.grade
            if not g.valid:
                md += ["> **Not a verified fix.** " + ("Normal behaviour breaks under the public tests."
                       if not g.public_ok else "The witness still fails, so the trojan is not fully "
                       "neutralized.") + " Shown for localization only.", ""]
            md += [f"**Root cause:** {best.patch.why}", "",
                   f"**Changed lines:** {best.patch.lines()}", "",
                   f"**Score:** {g.score}/100  " + ", ".join(f"{k} {v}" for k, v in g.parts.items()),
                   f"**Verified fix (behaviour intact + trojan gone):** {'yes' if g.valid else 'no'}", ""]
            if g.notes:
                md += ["**Open issues:** " + "; ".join(g.notes), ""]
            if not g.valid and self.llm is None:
                md += ["This run was **offline** (rules only); the rule patch above wasn't a verified "
                       "fix. A local model may find a better one: re-run with `--ollama-host "
                       "http://host.docker.internal:11434`.", ""]
            md += [f"**Trojan lines (reported localization):** {trojan_lines(task, best.patch, res.suspects)}", ""]
            md += ["```diff", best.patch.diff(task.sources).rstrip(), "```", ""]
        elif res.verdict == "clean":
            md += ["**Verdict: clean.** The witness passes on the unpatched design and no line looks like "
                   "a trigger, so no patch was made.", ""]
        elif res.verdict == "env-error":
            md += ["**Verdict: environment error.** The public tests fail on the *unpatched* design, so "
                   "the test harness or task is misconfigured (a compile error, a missing testbench, or "
                   "the public tests overlapping the witness). No patch was attempted -- fix the harness "
                   "first. Public-test log:", "",
                   "```", res.base.logs.get("public", "(no log)").strip()[-1200:], "```", ""]
        else:
            top = res.suspects[0] if res.suspects else None
            why = ("the rule set matched none of the suspect lines (the trigger's shape isn't one "
                   "the offline rules rewrite)" if res.suspects else
                   "localization found no suspect line to patch")
            md += [f"**Verdict: no-fix.** No candidate could be built: {why}.", ""]
            if top:
                md += [f"Most suspect line was `{top.file}:{top.line}` — `{top.text.strip()[:80]}` "
                       f"({', '.join(top.reasons)}).", ""]
            if self.llm is None:
                md += ["This run was **offline** (rules only). For a trigger shape the rules don't "
                       "cover, re-run with a local model to get LLM-generated patch candidates: "
                       "`python -m agent.ghostgate track3 <task> --ollama-host "
                       "http://host.docker.internal:11434`.", ""]
        if res.practice:
            md += ["**Practice check (answer key / clean reference):** " +
                   ", ".join(f"{k} {v}" for k, v in res.practice.items()), ""]
        md += ["## Candidates", "", "| # | origin | patch | score | notes |", "|---|---|---|---|---|"]
        for i, t in enumerate(res.tried, 1):
            md.append(f"| {i} | {t.patch.origin} | {t.patch.why} | {t.grade.score} | "
                      f"{'; '.join(t.grade.notes) or 'all checks pass'} |")
        md += ["", f"Cost: {res.usage}"]
        (out / "REPORT.md").write_text("\n".join(md) + "\n")
