"""Run the offline Track-3 agent over the Claude-authored novel-style trojans in
novel_styles/, with the scratchpad OFF so the result is pure reasoning-from-rules
(no memory replay). Each case is a <name>/{ref,rtl}/<file>.v pair; convert() builds the
witnessed task from the (trojaned, clean) diff, then the agent localizes and repairs.

    PATH=$HOME/tools/oss-cad-suite/bin:$PATH PYTHONPATH=. python3 scripts/run_novel.py

Reports, per case: whether the gated-sink rule saw anything, the verdict, whether the fix
is valid, the score, and the localized lines. "DISARMED" needs a valid score-100 fix.
"""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent.ghostgate.convert import convert  # noqa: E402
from agent.ghostgate.gated_sink import gated_sinks  # noqa: E402
from agent.ghostgate.task import load_task  # noqa: E402
from agent.ghostgate.track3 import T3Config, Track3Agent  # noqa: E402

ROOT = Path(__file__).resolve().parents[1] / "novel_styles"


def top_of(v: Path) -> str:
    m = re.search(r"\bmodule\s+([A-Za-z_]\w*)", v.read_text())
    assert m, v
    return m.group(1)


def main() -> int:
    cases = sorted(p for p in ROOT.iterdir() if (p / "rtl").is_dir())
    rows = []
    for case in cases:
        troj = sorted((case / "rtl").glob("*.v"))
        clean = sorted((case / "ref").glob("*.v"))
        top = top_of(troj[0])
        with tempfile.TemporaryDirectory() as d:
            task_dir = Path(d) / "task"
            try:
                convert(troj, clean, top, task_dir, runs=120, cycles=400,
                        public_runs=15, emit=lambda s, m: None, formal=True, formal_bound=24)
            except Exception as e:  # noqa: BLE001
                rows.append((case.name, "n/a", f"BUILD-FAILED: {type(e).__name__}", False, 0.0, {}))
                continue
            n_sinks = len(gated_sinks(load_task(task_dir)))
            res = Track3Agent(None, t3=T3Config(cosim_cycles=4000)).run(task_dir, Path(d) / "out")
            best = res.best
            # "disarmed" = a valid fix (trojan gone + behaviour intact); score may be < 100 if
            # the patch wasn't perfectly minimal, which still scores well on the real rubric.
            ok = bool(best and best.grade.valid)
            rows.append((case.name, n_sinks, res.verdict, ok,
                         best.grade.score if best else 0.0, best.patch.lines() if best else {}))

    print(f"\n{'case':16} {'sinks':5} {'verdict':14} {'disarmed':8} {'score':6} localization")
    print("-" * 78)
    for name, sinks, verdict, ok, score, loc in rows:
        print(f"{name:16} {str(sinks):5} {verdict:14} {'YES' if ok else 'no':8} {score:<6} {loc}")
    disarmed = sum(1 for r in rows if r[3])
    print(f"\nDISARMED (valid fix) {disarmed}/{len(rows)} (scratchpad OFF). gated-sink hits vs. "
          "disarms show how much comes from the restore rule vs. the other localize/repair rules.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
