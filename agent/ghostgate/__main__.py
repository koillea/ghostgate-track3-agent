"""
cli:  python -m agent.ghostgate track3 <task_dir> [--out out] [--offline]
      python -m agent.ghostgate track3 <task_dir> --base-url URL --api-key KEY --model NAME
--offline uses the free rule patches only (no model). without --base-url, ollama is used.
"""

from __future__ import annotations

import argparse
import json
import os

from ..core import LLM, Config, OllamaLLM, OpenAICompatLLM
from .scratchpad import Scratchpad
from .track3 import T3Config, Track3Agent


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="agent.ghostgate")
    ap.add_argument("track", choices=["track3", "bench"],
                    help="track3: one task; bench: every task under a folder")
    ap.add_argument("task", help="task folder containing task.json (bench: folder of task folders)")
    ap.add_argument("--history", default="scratchpad/bench_history.jsonl",
                    help="bench: append one summary line per run here")
    ap.add_argument("--out", default="gg_out")
    ap.add_argument("--offline", action="store_true", help="rule patches only, no model calls")
    ap.add_argument("--base-url")
    ap.add_argument("--api-key", default=os.environ.get("AGENT_API_KEY", ""))
    ap.add_argument("--model")
    ap.add_argument("--max-candidates", type=int, default=16)
    ap.add_argument("--llm-rounds", type=int, default=4)
    ap.add_argument("--scratchpad", default="scratchpad/track3.json",
                    help="memory file shared across runs (default scratchpad/track3.json)")
    ap.add_argument("--no-scratchpad", action="store_true", help="run without memory")
    a = ap.parse_args(argv)
    cfg = Config()
    if a.model:
        cfg.worker_model = a.model
    llm: LLM | None = None
    if not a.offline:
        llm = OpenAICompatLLM(a.base_url, a.api_key) if a.base_url else OllamaLLM(cfg=cfg)
    t3 = T3Config(max_candidates=a.max_candidates, llm_rounds=a.llm_rounds)
    pad = None if a.no_scratchpad else Scratchpad(a.scratchpad)
    if a.track == "bench":
        from .bench import run_bench
        summary = run_bench(a.task, a.out, llm, cfg, t3, pad, a.history,
                            emit=lambda s, m: print(f"[{s}] {m}", flush=True))
        print(json.dumps({k: v for k, v in summary.items() if k != "scratchpad"}, indent=1))
        print(f"report: {a.out}/BENCH.md")
        return
    agent = Track3Agent(llm, cfg, t3, emit=lambda s, m: print(f"[{s}] {m}", flush=True), scratchpad=pad)
    res = agent.run(a.task, a.out)
    if res.best:
        print(f"\nbest: {res.best.patch.why}  score {res.best.grade.score}/100  lines {res.best.patch.lines()}")
    print(f"report: {a.out}/REPORT.md")


if __name__ == "__main__":
    main()
