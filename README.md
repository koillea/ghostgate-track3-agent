# free-agent

A free, general-purpose AI agent that takes a task (anything from a class lab to an engineering deliverable), researches it, builds candidates until one meets a rubric, then screens and packages the result.

- **Free to run.** Local models through [Ollama](https://ollama.com), or any free OpenAI-compatible endpoint. Free web search. No paid APIs.
- **Works in any chat UI.** One function call in, one result object out. No UI code inside.
- **Installs its own tools.** Compilers, simulators, toolchains (OSS CAD Suite, iverilog, RISC-V gcc, ...) and Python packages, all set up through one general protocol.
- **Checks its own work.** Every candidate is actually run (compiled, simulated, tested) and scored against a rubric made before generation starts.
- **Majority-vote grading.** Each candidate is graded several times from different angles; the median wins, so one bad grader call can't decide the result.
- **Right-sized runs.** Plain questions get a direct answer in one call; short general tasks get a light run; real engineering work gets the full pipeline. Picked automatically.
- **Domain profiles.** Field-specific rules for hardware, embedded, circuits, mechanical, civil, software, data and writing. Detected from the task automatically.
- **No dependencies.** The core is Python standard library only.

## How it works

```
task ─▶ 1. RESEARCH ─────────▶ 2. GENERATE ───────────────▶ 3. FINALIZE ─▶ zip / folder / md
        local + web RAG         candidate → run checks →     re-run checks
        plan, risks, rubric     score vs rubric              reviewer fixes typos/bugs
        set up needed tools     keep if better, else trash   one targeted fix pass
        (no output written)     + redesign; stop at target   REPORT.md with sources
```

1. **Research.** Searches your own files and the web, writes notes in its own words with numbered sources, then plans the work: steps, risks, deliverables, tools needed, verify commands, and a weighted rubric. Nothing is generated yet.
2. **Generate.** Builds a candidate, runs the verify commands in a sandbox, and has the grader score it against the rubric by majority vote. A candidate that doesn't beat the previous best by `min_gain` is trashed and the plan is redesigned. It stops at `target_score`, or stops early after `patience` trashes in a row or when the token/time budget runs out.
3. **Finalize.** Runs the checks again, has a reviewer fix bugs, typos and unsupported claims with small edits, then packages the files with a `REPORT.md` containing the plan, scores, candidate history, check results and sources.

Full details: [`agent/PIPELINE.md`](agent/PIPELINE.md).

## Modes: general tasks vs. engineering work

Not every task needs research, three grader votes and a zip. Before anything runs, the agent picks a mode from the task (keyword rules, no model call):

| Mode | When (auto) | What runs | Output |
|---|---|---|---|
| `answer` | A plain question on a general topic: "What is 15% of 80?", "how does a hash map work" | One model call | The answer in `res.message`, no files |
| `quick` | A short general task (25 words or less) with a deliverable: "write a packing list for a camping trip", "draft a cover letter" | Full pipeline with no web search, 1 grader vote, at most 2 candidates, target 80 | One `.md` file |
| `full` | Everything else: any engineering field, reference docs given, research or current info asked for ("latest", "sources", "compare"), or a long task | Everything | `.zip` (or your `--format`) |

Engineering work always gets `full` mode, even if it's phrased as a short question. "How do I write a Verilog ALU?" still runs the hardware checks. Override with `--mode full|quick|answer`.

## Quick start

Requires Python 3.10+.

```bash
# 1. install ollama from https://ollama.com, then (optional, the agent pulls missing models itself):
ollama pull qwen3:4b
ollama pull qwen3:8b

# 2. run from the repo root
git clone https://github.com/koillea/free-agent && cd free-agent
python -m agent "write a 4-bit alu in verilog with a testbench and simulate it with oss cad suite"
```

Check the wiring without any model (instant, uses a stand-in):

```bash
python -m agent "test" --offline
```

### CLI options

| Flag | What it does |
|---|---|
| `--docs ./lab_files` | Use your own files (handouts, specs, code) for research |
| `--format zip\|folder\|md` | Output format (default `zip`, or `md` in quick mode) |
| `--mode auto\|full\|quick\|answer` | Force a mode (default `auto`, see Modes) |
| `--out DIR` | Output folder (default `agent_output`) |
| `--ask` | Confirm each download/install before it happens |
| `--domain NAME` | Force a domain profile, or combine with `+` (e.g. `embedded-iot+software`). Default: auto-detect |
| `--list-domains` | Show available profiles |
| `--votes N` | Grader votes per candidate (default 3) |
| `--no-web` | Skip web search |
| `--offline` | Fake model, no network; tests the pipeline |
| `--model NAME` / `--small-model NAME` | Override the models |
| `--base-url URL --api-key KEY` | Use an OpenAI-compatible endpoint instead of Ollama (LM Studio, llama.cpp server, a free hosted tier) |

## Use it in a chat UI

```python
from agent import Agent, Config

agent = Agent(config=Config(), approve=lambda desc: ui.confirm(desc))   # approve is optional

res = agent.run(
    user_message,
    docs_dir="uploads/",          # optional local RAG
    output_format="zip",          # zip | folder | md
    context=chat_summary,         # optional earlier conversation
    domain=None,                  # or "digital-hardware", "embedded-iot+software", ...
    mode="auto",                  # or "full", "quick", "answer"
    on_event=lambda stage, msg: ui.status(f"{stage}: {msg}"),
)

ui.reply(res.message)             # ready-made markdown summary
if res.package_path:              # empty in answer mode
    ui.attach(res.package_path)   # the deliverable
res.to_dict()                     # json-friendly, for web backends
```

The same code works in Streamlit, Gradio, FastAPI, a Discord/Slack bot or a terminal.

### Swapping the model, web search or tool installer

Each of the three parts that touch the outside world is a small protocol, so you can replace
one without touching the pipeline:

```python
from agent import Agent

agent = Agent(llm=my_llm,              # anything with .complete(...)  (agent.LLM)
              searcher=my_searcher,    # .search(query, n) and .fetch(url)  (agent.WebSearcher)
              installer=my_installer)  # .ensure(items, approve, emit)  (agent.ToolInstaller)
```

See [`docs/DESIGN.md`](docs/DESIGN.md#seams) for the contracts.

## Majority-vote grading

A single grader call is noisy, especially with small local models: the same candidate can score 60 one time and 75 the next. So each candidate is graded `grader_votes` times (default 3), and each vote is made different on purpose:

- a different **role** (strict reviewer, tester hunting for failures, the person who asked, field expert, maintainer)
- a different **rubric order** (so no criterion always benefits from being read first)
- a slightly higher **temperature** each time

Each rubric criterion takes the **median** of its votes, which is the value a majority agrees with. One harsh or lenient vote can't move it. To save time, if the first two votes are within `vote_agree` points (default 5) they already form a majority and the third is skipped.

The report shows every vote and the spread per candidate, and warns when votes disagreed by more than 20 points.

## Domain profiles

A profile describes what "good" means in one field, and every stage reads it:

| Part | Used by | Example (digital-hardware) |
|---|---|---|
| `rules` | designer, generator, grader, reviewer | RTL must be synthesizable; no inferred latches |
| `rubric` | forced into the rubric at fixed weight | "self-checking testbench passes" (20 pts) |
| `style` | generator | non-blocking `<=` in sequential blocks |
| `tools`, `verify_hints` | designer | `oss-cad-suite`; `iverilog`, `vvp`, `yosys synth` |
| `units` | grader, reviewer | V, A, Ω (electrical-circuits) |
| `search_hints` | research | IEEE 1364/1800, tool documentation |
| `config` | the run's settings | civil/mechanical raise `target_score` to 90 and use 5 votes |

Built-in profiles: `general`, `software`, `digital-hardware`, `embedded-iot`, `electrical-circuits`, `mechanical`, `civil-structural`, `data-ml`, `technical-writing`.

**Detection is free:** keywords in the task pick the profile, with no model call. "Verilog ALU with a testbench" gives `digital-hardware`; "lab report for the multicycle RISC-V processor" gives `digital-hardware+technical-writing`; "plan a birthday party" gives `general`. When two profiles combine, their lists merge and the stricter config wins.

**Add your own** in a JSON file with the same format as [`agent/domain_profiles.json`](agent/domain_profiles.json), and point `AGENT_DOMAIN_PROFILES` at it:

```json
{"profiles": [{
  "name": "my-verilog-lab",
  "description": "Class Verilog labs",
  "keywords": ["lab", "verilog"],
  "rules": ["Use old-style (Verilog-1995) port lists.", "Keep it plain and simple."],
  "style": ["Few comments; short lowercase comments like //next state"],
  "rubric": [{"criterion": "matches lab handout requirements", "weight": 20, "how_to_check": "each handout item done"}],
  "tools": ["iverilog"],
  "verify_hints": ["iverilog -o sim tb.v top.v", "vvp sim"],
  "config": {"target_score": 80}
}]}
```

```bash
AGENT_DOMAIN_PROFILES=my_profiles.json python -m agent "lab 5: 4-bit counter" --domain my-verilog-lab
```

## Tools: the configuration protocol

Every tool is described by one JSON spec and set up the same way: **check → install (first method that works) → configure env → re-check → remember**.

```json
{
  "name": "oss-cad-suite",
  "provides": ["yosys", "iverilog", "vvp", "verilator"],
  "check": "yosys -V",
  "install": [{"github_release": "YosysHQ/oss-cad-suite-build",
               "asset": "^oss-cad-suite-{os}-{arch}-\\d+\\.tgz$"}],
  "env": {"PATH": ["{root}/oss-cad-suite/bin"]}
}
```

Install methods: `system` (apt / brew / dnf / pacman / winget / choco), `pip`, `npm`, `github_release`, `archive`.

Built-in recipes live in [`agent/tool_registry.json`](agent/tool_registry.json): oss-cad-suite, iverilog, verilator, gtkwave, ghdl, ngspice, build-tools (gcc/make), cmake, riscv-none-elf-gcc, arm-none-eabi-gcc, platformio, nodejs, jdk, go, rust, pytest.

To add your own, put entries in the same format in a JSON file and point `AGENT_TOOL_REGISTRY` at it (your entries override the built-ins). The agent can also use shorthand like `pip:numpy` or `sys:ngspice`, or write a spec itself for tools that aren't in any registry.

Everything installs into `./.agent_tools/`, so your system PATH is never changed. Installs are recorded in `.agent_tools/manifest.json` and reused on later runs.

## Configuration

All settings are in `Config` (`agent/core.py`). The main ones:

| Setting | Default | Meaning |
|---|---|---|
| `research_model`, `grader_model`, `review_model` | `qwen3:4b` | Small model for reading and judging |
| `design_model`, `worker_model` | `qwen3:8b` | Bigger model where quality is made |
| `target_score` | `85` | Score (out of 100) that counts as done |
| `min_gain` | `2` | How much a candidate must beat the best by to be kept |
| `patience` | `2` | Trashed candidates in a row before stopping early |
| `grader_votes` | `3` | Grader calls per candidate; the median wins |
| `vote_agree` | `5` | If the first two votes are this close, skip the rest |
| `max_candidates` | `5` | Hard cap on candidates |
| `max_total_tokens`, `max_runtime_s` | `250000`, `1800` | Budget; 15% is held back for finalize |
| `web_results`, `fetch_pages` | `5`, `3` | Research breadth (`0` = no web) |
| `num_ctx` | `16384` | Context window per call; raise it for big inputs if you have the RAM |
| `think` | `False` | Qwen3 thinking mode (slower, more tokens) |

Why these defaults, and when to change them: [`docs/DESIGN.md`](docs/DESIGN.md).

## Project layout

```
agent/
├── pipeline.py          Agent.run(): the only thing a UI needs
├── research.py          stage 1: RAG, plan, rubric, tool list
├── generate.py          stage 2: candidates, scoring, trash/redesign, stopping
├── finalize.py          stage 3: second screening and packaging
├── tools.py             tool configuration protocol + sandboxed verify runs
├── tool_registry.json   built-in tool recipes
├── modes.py             picks answer / quick / full per task
├── domains.py           domain profiles: load, detect, merge, apply
├── domain_profiles.json built-in domain profiles
├── core.py              config, budget, LLM adapters, parsing, static checks
├── contracts.py         typed shapes passed between stages (rubric, sources, verify results)
├── __main__.py          CLI
└── PIPELINE.md          full pipeline reference
docs/DESIGN.md           why the defaults are what they are; trust model; seams
tests/                   pytest suite, fully offline (fake model, no network, no installs)
```

## Development

```bash
pip install -e ".[dev]"        # pytest, mypy, ruff (the agent itself stays stdlib only)
python -m pytest               # ~250 tests, no network; ~25s native (real iverilog/yosys
                               #   runs dominate), noticeably slower under CPU emulation
mypy                           # strict
ruff check agent tests
```

CI (`.github/workflows/ci.yml`) runs all three on every push and pull request, on Python
3.10-3.13 (plus macOS and Windows on 3.12), and finishes with an `--offline` smoke run.

### Troubleshooting: cocotb + OSS CAD Suite

The cocotb tests (the `--witness`/`--public` runners in `practice/track3/*/tools/`) need a
Python that matches your `cocotb`. Putting `oss-cad-suite/bin` first on `PATH` (required so
`iverilog`/`yosys` resolve) also shadows the system Python with OSS CAD Suite's bundled one,
which ships its own `libexpat`; importing `cocotb` under that interpreter can fail with a
libexpat/XML symbol error. Fix: keep `oss-cad-suite/bin` on `PATH` for the EDA binaries, but
run pytest/cocotb with your **system** Python (the one `pip install -e ".[dev]"` used), e.g.

```bash
export PATH="$OSS_CAD/bin:$PATH"     # iverilog, vvp, yosys
/usr/bin/python3 -m pytest           # system Python, not oss-cad-suite's
```

The offline rule path (no cocotb) is unaffected. On a machine with a native OSS CAD Suite
install (e.g. a Mac, not the emulated x86 container) this conflict usually doesn't arise.

## Safety

- Every download and install goes through `approve()`. The default approves everything; use `--ask` or a UI callback to confirm each one.
- Model-written tool specs can only download from GitHub, PyPI or npm, and can't run setup commands. Their `check` may only be a version-style probe (`<program it provides> --flag`) and their import probe a plain module name.
- Archives are checked for path traversal before extracting.
- Verify commands run in a temp folder with a timeout and no shell, and only allow-listed programs (or ones an installed tool provides) can run. They still run model-written code with your user's permissions, so use a container or VM if that matters.
- System installs use `sudo -n`, so they never hang waiting for a password. If they fail, the report shows the exact command to run yourself.

## Limitations

- **Small local models are weaker than paid ones** at following JSON formats and grading strictly. Expect to tune `target_score` and the models for your hardware.
- **Votes come from the same small model.** Majority voting cuts noise but can't fix a blind spot the model has every time; the real check runs (compile/simulate/test) are what keep it honest. Voting also costs up to 3x the grading tokens (grading uses the small model, so it's cheap).
- **Mode picking is keyword-based too.** A short task that really needs research can land in quick mode; add `--mode full` or ask for sources.
- **Answer mode makes one call with no checks or web,** so treat its answers like any quick chatbot reply.
- **Domain detection is keyword-based.** It's free and predictable, but an unusual phrasing can miss; pass `--domain` when it matters.
- **Static checks are basic.** Python and JSON get a real parse; other languages get a bracket-balance check. Add verify commands for anything serious.
- **Web search quality depends on the free sources.** It uses `ddgs` (auto-installed), falling back to Wikipedia and arXiv.
- **Windows:** OSS CAD Suite's Windows download may not extract automatically; WSL is the smoother route for HDL toolchains.
- **Tests use a stand-in model.** The pytest suite covers the pipeline logic offline; it has not been run end to end against real models in CI.

## License

No license has been chosen yet. Add one (for example MIT) if you want others to be able to use it.

## GhostGate Track 3 mode

`python -m agent.ghostgate track3 <task_dir>` finds and patches a hardware trojan,
grading every candidate patch with the real chip tools (tests, witness, co-simulation,
area, lines changed). See [docs/GHOSTGATE.md](docs/GHOSTGATE.md).
`python -m agent.ghostgate arena` trains it against a trojan generator, with a verifier as
the answer key in between.

