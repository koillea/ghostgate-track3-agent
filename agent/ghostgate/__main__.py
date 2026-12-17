"""
cli:  python -m agent.ghostgate track3 <task_dir> [--out out] [--offline]
      python -m agent.ghostgate track3 <task_dir> --base-url URL --api-key KEY --model NAME
--offline uses the free rule patches only (no model). without --base-url, ollama is used.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from ..core import LLM, Config, OllamaLLM, OpenAICompatLLM
from .scratchpad import Scratchpad
from .track3 import T3Config, Track3Agent


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="agent.ghostgate")
    ap.add_argument("track", choices=["track3", "bench", "arena", "mcp"],
                    help="track3: one task; bench: every task under a folder; "
                         "arena: generator -> verifier -> repairer training loop; "
                         "mcp: serve the hardware tools over the Model Context Protocol (stdio)")
    ap.add_argument("task", nargs="?", default="",
                    help="task folder containing task.json (bench: folder of task folders)")
    ap.add_argument("--designs", nargs="*", default=["practice/track3"],
                    help="arena: clean designs (task folders, uses their ref/) or file.v[,f2.v]:top")
    ap.add_argument("--minutes", type=float, default=30.0, help="arena: how long to run")
    ap.add_argument("--cases", type=int, default=0, help="arena: stop after this many repairs")
    ap.add_argument("--bench", help="arena: benchmark folder (Trust-Hub) run before and after")
    ap.add_argument("--references", nargs="*", default=[],
                    help="arena: task folders the verifier compares trojan patterns against")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--history", default="",
                    help="bench: append one summary line per run here (default <out>/bench_history.jsonl; "
                         "pass a path to keep a persistent trend, e.g. scratchpad/bench_history.jsonl)")
    ap.add_argument("--out", default="gg_out")
    ap.add_argument("--offline", action="store_true", help="rule patches only, no model calls")
    ap.add_argument("--base-url")
    ap.add_argument("--ollama-host", default=os.environ.get("OLLAMA_HOST", "http://localhost:11434"),
                    help="online (non-offline) runs without --base-url call Ollama here "
                         "(default http://localhost:11434, or $OLLAMA_HOST)")
    ap.add_argument("--api-key", default=os.environ.get("AGENT_API_KEY", ""))
    ap.add_argument("--model")
    ap.add_argument("--num-ctx", type=int, default=0,
                    help="online: Ollama context window per call (0 = default 16384). Lower it "
                         "to cut RAM on a small machine, e.g. --num-ctx 4096; big designs may "
                         "truncate below ~8192.")
    ap.add_argument("--max-candidates", type=int, default=16)
    ap.add_argument("--llm-rounds", type=int, default=4)
    ap.add_argument("--scratchpad", default="",
                    help="memory file shared across runs. Default: a fresh file under <out> "
                         "(<out>/track3.json), so a run never overwrites the committed "
                         "scratchpad/track3.json. Pass a path to reuse persistent memory, e.g. "
                         "--scratchpad scratchpad/track3.json")
    ap.add_argument("--no-scratchpad", action="store_true", help="run without memory")
    ap.add_argument("--progress-branch", default="",
                    help="arena: push milestones (100/100 trojan, clean disarm, new lesson) to this "
                         "GitHub branch as they happen. OFF by default (no push); pass e.g. "
                         "--progress-branch arena-progress to opt in (overnight.sh sets it)")
    ap.add_argument("--generator", default="in-process",
                    help="arena: trojan source. in-process (built-in insert.py, default); "
                         "cmd:<command> (run a local program per output); or watch:<dir> (pick up "
                         "outputs a local program drops in a directory). See docs/GENERATOR.md")
    ap.add_argument("--gen-delay", type=float, default=10.0,
                    help="arena: seconds to wait between generating trojans (default 10; 0 = "
                         "as fast as backpressure allows). Paces the generator / eases load.")
    ap.add_argument("--generator-mode", default="blind", choices=["blind", "adversarial"],
                    help="arena: how the built-in generator picks shapes. blind (default): uniform, "
                         "never steers by what survived, with a per-shape cooldown + share cap, so no "
                         "one shape floods a run. adversarial: survival-weighted Thompson sampling "
                         "(cooldown + cap still enforced) — the generator fights back")
    a = ap.parse_args(argv)
    if a.track == "mcp":
        from .mcp_server import serve
        serve()
        return
    cfg = Config()
    if a.model:
        cfg.worker_model = a.model
    if a.num_ctx:
        cfg.num_ctx = a.num_ctx
    llm: LLM | None = None
    if not a.offline:
        if a.base_url:
            llm = OpenAICompatLLM(a.base_url, a.api_key)
        else:
            ol = OllamaLLM(host=a.ollama_host, cfg=cfg)
            ok, msg = ol.reachable()
            print(f"[ollama] {msg}", flush=True)
            if not ok:
                raise SystemExit(1)
            llm = ol
    t3 = T3Config(max_candidates=a.max_candidates, llm_rounds=a.llm_rounds)

    # Memory defaults to a fresh file under --out, so a run never clobbers the committed
    # scratchpad/track3.json. Pass --scratchpad PATH to reuse persistent memory on purpose.
    def resolve_pad() -> Scratchpad | None:
        if a.no_scratchpad:
            return None
        return Scratchpad(a.scratchpad or (Path(a.out) / "track3.json"))

    if a.track == "arena":
        from .arena import load_designs, run_arena
        s = run_arena(load_designs(a.designs), Path(a.out), a.minutes, a.cases, a.seed, llm, cfg,
                      T3Config(max_candidates=min(a.max_candidates, 12), llm_rounds=min(a.llm_rounds, 2),
                               cosim_cycles=5000),
                      Path(a.scratchpad).parent if a.scratchpad and not a.no_scratchpad else None,
                      [Path(r) for r in a.references], Path(a.bench) if a.bench else None,
                      emit=lambda s, m: print(f"[{s}] {m}", flush=True),
                      progress_branch=(a.progress_branch or None),
                      gen_spec=a.generator, gen_mode=a.generator_mode, gen_delay=a.gen_delay)
        print(json.dumps({k: v for k, v in s.items() if not k.startswith("bench")}, indent=1))
        print(f"report: {a.out}/ARENA.md")
        return
    if a.track == "bench":
        from .bench import run_bench
        history = a.history or (Path(a.out) / "bench_history.jsonl")
        summary = run_bench(a.task, a.out, llm, cfg, t3, resolve_pad(), history,
                            emit=lambda s, m: print(f"[{s}] {m}", flush=True))
        print(json.dumps({k: v for k, v in summary.items() if k != "scratchpad"}, indent=1))
        print(f"report: {a.out}/BENCH.md")
        return
    agent = Track3Agent(llm, cfg, t3, emit=lambda s, m: print(f"[{s}] {m}", flush=True),
                        scratchpad=resolve_pad())
    res = agent.run(a.task, a.out)
    if res.best:
        print(f"\nbest: {res.best.patch.why}  score {res.best.grade.score}/100  lines {res.best.patch.lines()}")
    print(f"report: {a.out}/REPORT.md")


if __name__ == "__main__":
    main()
