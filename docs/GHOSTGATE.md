# GhostGate Track 3 mode (IEEE HOST 2027, Remediation)

`agent/ghostgate/` reuses the general agent's candidate loop (candidates -> score ->
keep best -> stop) for Track 3, with one big change: **every candidate is graded by
the real chip tools the way the judges grade, not by LLM votes.**

## What Track 3 asks (CFP, pages 2-3)

The agent gets a design with exactly one trojan plus a failure signature. It must
localize the root cause and submit a patch. Scoring: localization 40, fix validity
40 (public tests pass, the witness no longer fails, equivalent outside the changed
lines, area within budget), cost 20 (tokens, wall time, CPU hours). The autonomy
multiplier is x1.0 / x0.85 / x0.6. Each round runs 4 h on 16 cores.

## Pipeline

```
task.json ──> baseline   witness must FAIL, public tests must PASS, cell count     (task.py, grade.py)
          ──> localize   free heuristics rank suspect lines with reasons           (localize.py)
                           magic constant compares, time-bomb counters, trigger
                           registers and their uses, `||` bypass terms in guards,
                           names from the failure signature, state the spec never mentions
          ──> candidates rule patches first (free), then LLM patches               (repair.py, track3.py)
                           drop_or_term | tie_trigger | false_compare | combos
                           LLM sees numbered source, suspects, failing checks of the best so far
          ──> grade      every candidate, real tools, no model call                (grade.py, eda.py)
                           witness 35 | public 25 | preserve 20 | area 10 | minimal 10
          ──> report     patched rtl, patch.diff, REPORT.md, report.json, log.jsonl (track3.py)
```

* **preserve** is random co-simulation (iverilog) of the patch against the given design:
  same random inputs, compare every output every cycle, in short runs from reset so
  time bombs stay asleep. It is the free proxy for "equivalent outside the changed
  lines". When a trigger fires often under random inputs, it is scored relative to the
  closest valid candidate.
* **Localization**: the report names every trojan line, not just the changed ones:
  the changed lines, the trigger registers they cut off, and state the patch left dead
  (for example a time-bomb counter).
* **Practice only**: `reference` (clean design) and `answer_key` in task.json give a
  precision/recall and a formal equivalence check (yosys equiv) against the clean
  design. They are never shown to the model or used to pick candidates.

## Run it

```bash
# chip tools: Kenneth's Docker image (hwsec target) or OSS CAD Suite on PATH, plus `pip install cocotb`
python -m agent.ghostgate track3 practice/track3/secure_reg --offline          # rules only, free
python -m agent.ghostgate track3 <task_dir> --model qwen3:8b                   # + local LLM via ollama
python -m agent.ghostgate track3 <task_dir> --base-url URL --api-key KEY --model NAME
```

Practice tasks in `practice/track3/`: `secure_reg` (Kenneth's 0xDE,0xAD lock bypass),
`acc_bomb` (time bomb after 3000 ops), `debug_leak` (magic config leaks the key),
`seq_unlock` (no magic constant: 4 cycles of lock+write bypass the lock). The offline
rules fix all four with a 1-line patch that is formally equivalent to the clean design.

## Scratchpad (memory across runs)

`agent/ghostgate/scratchpad.py`. By default a run writes a fresh memory file under its
`--out` dir, so it never overwrites a committed one; pass `--scratchpad scratchpad/track3.json`
to reuse (and commit) persistent memory on purpose.

* After every run it saves the case (features of the suspect lines), the winning fix,
  every failed fix with the checks it failed, and win/try counts per rule.
* Next run: past winning fixes are **replayed** onto any line with the same shape (names and
  constants abstracted, so a fix transfers to a design with different signal names);
  rules that keep winning are tried first; fixes that already failed on a same-shaped line
  are tried last; the LLM prompt gets the closest past cases, wins and failures.
* `python -m agent.ghostgate bench <folder>` runs every task, **leave-one-out** (a task never
  reuses what it taught itself, so the score measures transfer, not recall), and appends a line
  to `<out>/bench_history.jsonl` (pass `--history scratchpad/bench_history.jsonl` for a committed
  trend). A bench run starts from empty memory and never writes the committed `scratchpad/` tree.

Example: `perm_streak` (renamed signals, no spec, no magic constant) is unsolvable offline.
After `seq_unlock` is solved once, the scratchpad replays that fix and solves it,
formally equivalent to the clean design.

## Trust-Hub benchmarks

`scripts/build_trusthub.py <downloads> --out trusthub` turns Trust-Hub downloads into tasks
with `agent/ghostgate/convert.py`, which works for any (trojaned, clean) pair: random
stimulus seeded with the design's own constants finds a run where the two differ (the
witness), runs where they agree become the public tests, and the answer key is the diff.
Raw Trust-Hub files are never committed (keep them in the private `trusthub-benchmarks`
repo); `trusthub/` is git-ignored. Supported now: RS232-T100, AES-T100, AES-T1000.
Skipped with a reason: RS232-T200 (no functional effect), RS232-T1000..T1900 (netlists
that need the authors' cell library).

`.github/workflows/nightly-bench.yml` runs the benchmark every night (3 AM Pacific),
including Trust-Hub tasks when the `TRUSTHUB_TOKEN` secret can read `trusthub-benchmarks`,
and commits the updated scratchpad and score history back.

## Training arena: generator, verifier, repairer

```bash
python -m agent.ghostgate arena --designs practice/track3 trusthub/ --offline --minutes 60 \
    --bench trusthub/ --references trusthub/ --out arena_out
```

Three agents on an assembly line, each in its own thread, sharing `<out>/scratchpad/`:

| agent | file | job |
|---|---|---|
| generator | `insert.py`, `arena.py` | hides a trojan in a clean design: 4 triggers (magic value, two-step sequence, time bomb, wide AND of bits) x 5 payloads (invert, flip a bit, zero, freeze, leak) x 4 stealth styles (own wire, inlined, split over two wires, named like a real signal). Random names, constants and counter widths. With a model configured, ~30% are written by the LLM instead. |
| verifier | `verify.py` | read-only answer key. Scores each trojan out of 100 (present 15, compiles 15, fires 25, dormant 15, payload reaches an output 10, overhead 10, compact 10). Rejects broken RTL, no-ops, never-firing or always-on trojans and lines the generator claimed wrongly, and sends the score and errors back. When it rejects one, it puts a clean decoy in the repair queue. Accepted trojans go to `verifier/queue/` without `ref/` or the answer key, which stay in `verifier/keys/`. |
| repairer | `track3.py` | the normal Track 3 agent with its scratchpad. Cases wait in the queue so it is never interrupted. A design whose witness already passes and has no strong suspect is called clean and left alone. After every case it appends an open write-up (suspect lines, reasons, the fix and why) to `findings.jsonl`. |

After each repair the verifier re-checks the result with a fresh random search (a different
seed from the witness): **disarmed** means no output differs from the clean design at all;
**still_fires** / **missed** count as the trojan surviving; **side_effects** means the trojan
is gone but something else changed. For decoys: **left_clean** or **false_repair**.

The generator learns from that: per strategy (trigger/payload/style) it keeps how often it was
rejected, verified, survived or disarmed and which repair rule cut it, picks the next strategy
by Thompson sampling (likely to survive x likely to be valid x low overhead), and retires a
strategy after 3 disarms with no survivor or 4 rejections with no valid trojan.
`ARENA.md` shows the learning curve in blocks of 10 trojans, every strategy's record, the
latest lessons, and the Trust-Hub benchmark before and after the run.

### Watching the loop (every agent's thinking)

A run writes `arena_out/timeline.log`: one timestamped line per step, tail it live with
`tail -f arena_out/timeline.log`. It shows the generator's plan (signature + trigger mix),
the verifier's full rubric breakdown and why it accepted or bounced each trojan, the
repairer's step-by-step reasoning (baseline, every suspect it localized, each candidate
patch and its score, its clean/dormant verdict), and every referee outcome.

Each agent also keeps a durable trace: the repairer writes `arena_out/repairs/<case>/log.jsonl`
and `REPORT.md` (its whole candidate search, with the model's responses when a model is
used), the generator keeps `scratchpad/arena/generator.json`, and `history.jsonl` /
`runs/` hold the structured record. In `--offline` mode there is no model text to show;
the "thinking" is the rule-based reasoning in those lines. With a model configured, its
replies flow through the same log.

### Bigger cores to practice on

The built-in `practice/track3` cores are tiny. `bash scripts/fetch_cores.sh` stages two
real, self-contained clean designs into `arena_designs/` (git-ignored): the **secworks
AES** core (BSD-2) and the **CSAW 2026 FIR audio filter** baseline. Point `--designs` at
them with the `file.v[,file2.v]:top` form (AES is multi-file):

```bash
python -m agent.ghostgate arena --offline --minutes 60 \
  --designs practice/track3 "arena_designs/fir/fir_audio_top.v:fir_audio_top" \
  "$(ls arena_designs/aes/*.v | paste -sd,):aes"
```

Each output now carries **1-3 trojans wrapped into one core**, and the generator varies
the kind and the count: it never repeats a trigger type back-to-back, never repeats the
same (count, trigger-mix) as the previous output, and can only reuse a combination once it
has not appeared for at least 3 runs. Trojans that do not compile on a given core are
caught by the verifier and sent back, and the generator learns which families fit which
core.

Files in `scratchpad/arena/` (the default `--scratchpad`, committed to git): `track3.json` (repairer memory), `generator.json` (generator
memory), `findings.jsonl` (repairer write-ups, not committed), and `runs/`: every finished run
leaves its full report (`runs/<date>.md`) and a line in `runs/index.jsonl` with per-agent
takeaways. At the start of a run all three agents read the last three: the generator and
the repairer put them in their model prompts, and ARENA.md compares against the previous
run. The `arena` workflow (Actions tab, run by hand or nightly) commits this folder back.

## Task format (until the official harness ships 1/8/2027)

See the docstring in `agent/ghostgate/task.py`. When GhostGate publishes its harness
interface, only `load_task()` and the output writer should need to change.

## Known gaps / next steps

* Trojans with no magic constant **and** no spec hint need the LLM path.
* Gate-level netlists: the heuristics read RTL; netlist trojans will lean on the LLM
  and on structural checks (rare-signal analysis) still to be added.
* Multi-file designs work but localization does not yet follow signals across modules.
* Hook in the official witness/trace format and the official area metric once released.
