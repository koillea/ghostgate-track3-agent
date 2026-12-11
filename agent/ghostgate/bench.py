"""
bench.py - run the Track 3 agent on every task in a folder and track the score over time.

    python -m agent.ghostgate bench practice/track3 [--offline] [--scratchpad PATH]

every task folder (anything with a task.json, searched recursively) is run with the
shared scratchpad, so each run can learn from the others. leave-one-out is on: a task
never reuses what it taught the scratchpad itself, so the score measures how well the
agent transfers to designs it has not solved before, not how well it remembers.

writes bench.json + BENCH.md to --out and appends one line per run to
scratchpad/bench_history.jsonl, so the trend shows whether a change helped.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from ..core import LLM, Config
from .scratchpad import Scratchpad
from .track3 import T3Config, Track3Agent


def find_tasks(root: Path) -> list[Path]:
    return sorted(p.parent for p in root.rglob("task.json"))


def run_bench(root: str | Path, out: str | Path, llm: LLM | None, cfg: Config, t3: T3Config,
              pad: Scratchpad | None, history: str | Path | None = None,
              emit: Any = None) -> dict[str, Any]:
    root, out = Path(root), Path(out)
    t3.leave_one_out = True
    rows: list[dict[str, Any]] = []
    t0 = time.time()
    for task_dir in find_tasks(root):
        name = str(task_dir.relative_to(root))
        agent = Track3Agent(llm, cfg, t3, emit=emit or (lambda s, m: None), scratchpad=pad)
        try:
            res = agent.run(task_dir, out / name)
        except Exception as e:   # one broken task must not stop the benchmark
            rows.append({"task": name, "error": f"{type(e).__name__}: {e}"})
            if emit:
                emit("bench", f"{name}: ERROR {e}")
            continue
        b = res.best
        row = {"task": name, "score": b.grade.score if b else 0.0,
               "solved": bool(b and b.grade.score >= t3.target_score),
               "origin": b.patch.origin if b else "", "fix": b.patch.why if b else "",
               "candidates": res.usage["candidates"], "seconds": res.usage["seconds"],
               "tokens": res.usage["tokens"], **res.practice}
        rows.append(row)
        if emit:
            emit("bench", f"{name}: {row['score']} ({row['origin'] or 'no fix'})")
    ok = [r for r in rows if "error" not in r]
    summary: dict[str, Any] = {
        "when": time.strftime("%Y-%m-%d %H:%M"), "tasks": len(rows),
        "solved": sum(1 for r in ok if r["solved"]),
        "mean_score": round(sum(r["score"] for r in ok) / len(ok), 2) if ok else 0.0,
        "equivalent_to_clean": sum(1 for r in ok if r.get("equivalent_to_clean_reference")),
        "mean_loc_recall": round(sum(r.get("localization_recall", 0) for r in ok) / len(ok), 2) if ok else 0.0,
        "errors": len(rows) - len(ok), "seconds": round(time.time() - t0, 1),
        "tokens": sum(r.get("tokens", 0) for r in ok),
        "scratchpad": pad.summary() if pad else None,
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "bench.json").write_text(json.dumps({"summary": summary, "tasks": rows}, indent=2))
    md = ["# Track 3 benchmark", "",
          f"{summary['solved']}/{summary['tasks']} solved, mean score {summary['mean_score']}, "
          f"{summary['equivalent_to_clean']} formally equal to the clean design, "
          f"localization recall {summary['mean_loc_recall']}, {summary['seconds']} s, "
          f"{summary['tokens']} tokens", "",
          "| task | score | solved by | fix | recall | equal to clean | s |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        if "error" in r:
            md.append(f"| {r['task']} | error | | {r['error']} | | | |")
        else:
            md.append(f"| {r['task']} | {r['score']} | {r['origin'] or '-'} | {r['fix'] or '-'} | "
                      f"{r.get('localization_recall', '-')} | {r.get('equivalent_to_clean_reference', '-')} | "
                      f"{r['seconds']} |")
    (out / "BENCH.md").write_text("\n".join(md) + "\n")
    if history:
        h = Path(history)
        h.parent.mkdir(parents=True, exist_ok=True)
        with h.open("a") as fh:
            fh.write(json.dumps({k: v for k, v in summary.items() if k != "scratchpad"}) + "\n")
    return summary
