"""
core.py - shared pieces for every stage: config, budget, free llm adapters, parsing, checks.
no ui code and no paid apis. stdlib only.

    Config      every tunable knob, with the defaults explained in docs/DESIGN.md
    Budget      token + wall-clock accounting; stages ask it whether to stop
    LLM         the model protocol every stage calls (complete -> Reply)
    OllamaLLM / OpenAICompatLLM / FakeLLM   the three built-in implementations
    parse_files / render_files              the "=== FILE: path ===" wire format
    static_check                            free syntax/placeholder checks, no model call
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar

from .contracts import CheckReport, FileReport, Usage

# progress callback: emit(stage, message). the chat ui shows these as status lines.
Emit = Callable[[str, str], None]
T = TypeVar("T")


# ---------------------------------------------------------------- config

@dataclass
class Config:
    """every knob in one place. a run deep-copies it, so domain profiles and quick mode
    only change their own run. rationale for the defaults: docs/DESIGN.md."""

    # free local models via ollama (ollama pull qwen3:4b && ollama pull qwen3:8b)
    # small model reads/grades, bigger model only where quality is made
    research_model: str = "qwen3:4b"
    design_model: str = "qwen3:8b"
    worker_model: str = "qwen3:8b"
    grader_model: str = "qwen3:4b"
    review_model: str = "qwen3:4b"
    num_ctx: int = 16384             # ollama context window per call
    think: bool = False              # qwen3 thinking mode burns tokens/time; off by default

    # research
    web_results: int = 5             # 0 = offline / no web
    fetch_pages: int = 3             # how many result pages to actually read
    local_top_k: int = 6             # chunks pulled from your own docs
    web_top_k: int = 6               # chunks kept from fetched pages

    # generate loop
    target_score: float = 85.0       # out of 100, "up to standard"
    min_gain: float = 2.0            # a candidate must beat the best by this much
    max_candidates: int = 5
    patience: int = 2                # consecutive trashed candidates before early stop
    grader_votes: int = 3            # independent grader calls per candidate (median wins)
    vote_agree: float = 5.0          # if the first 2 votes are this close, skip the rest

    # limits (free != unlimited: these cap runtime and free-tier rate limits)
    max_total_tokens: int = 250_000
    finalize_reserve: float = 0.15   # fraction of token budget held back for finalize
    max_runtime_s: int = 1800
    max_out_tokens: int = 6000
    max_render_chars: int = 40000    # cap on files shown to grader/reviewer


# ---------------------------------------------------------------- budget

class Budget:
    """tracks tokens + wall time. free models cost time, not money."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.tokens = 0
        self.start = time.time()
        self.calls: list[dict[str, Any]] = []

    def add(self, model: str, usage: dict[str, int], stage: str = "") -> None:
        """record one model call. usage = {"in": prompt tokens, "out": completion tokens}."""
        n = usage.get("in", 0) + usage.get("out", 0)
        self.tokens += n
        self.calls.append({"stage": stage, "model": model, **usage})

    def elapsed(self) -> float:
        return time.time() - self.start

    def exhausted(self, reserve_frac: float = 0.0) -> bool:
        """true once tokens or runtime hit the cap. reserve_frac holds back a share of
        the token budget (generate passes cfg.finalize_reserve so finalize can still run)."""
        limit = self.cfg.max_total_tokens * (1 - reserve_frac)
        return self.tokens >= limit or self.elapsed() >= self.cfg.max_runtime_s

    def summary(self) -> Usage:
        return {"tokens": self.tokens, "calls": len(self.calls),
                "seconds": round(self.elapsed(), 1)}


# ---------------------------------------------------------------- llm adapters

@dataclass
class Reply:
    """what every LLM.complete returns. text has <think> blocks already stripped."""
    text: str
    sources: list[dict[str, Any]] = field(default_factory=list)


class LLM(Protocol):
    """the model seam. implement `complete` and the whole pipeline runs on your backend.

    contract: record usage with budget.add(model, {"in": n, "out": m}, stage); honour
    json_mode by asking the backend for a json object when it can (callers still parse
    defensively with extract_json); temperature=None means "your default"."""

    def complete(self, budget: Budget, model: str, system: str, prompt: str,
                 max_tokens: int, json_mode: bool = False, stage: str = "",
                 temperature: float | None = None) -> Reply: ...


THINK_RE = re.compile(r"<think>.*?</think>", re.S)


def _post(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: int) -> Any:
    import urllib.request
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


class OllamaLLM:
    """free + local. install ollama, then `ollama pull qwen3:8b`. stdlib only."""

    def __init__(self, host: str = "http://localhost:11434", cfg: Config | None = None,
                 timeout: int = 600):
        self.host = host.rstrip("/")
        self.cfg = cfg or Config()
        self.timeout = timeout

    def reachable(self) -> tuple[bool, str]:
        """Preflight: is an Ollama server answering at self.host, and are the models
        this run needs pulled? Returns (ok, human-readable message). stdlib only."""
        import urllib.error
        import urllib.request
        try:
            with urllib.request.urlopen(f"{self.host}/api/tags", timeout=5) as r:
                tags = json.loads(r.read().decode())
        except (urllib.error.URLError, OSError) as e:
            return False, (f"no Ollama server at {self.host} ({e}). "
                           f"start it with `ollama serve`, or pass --base-url for a "
                           f"different endpoint, or --offline to run with no model.")
        have = {m.get("name", "").split(":")[0]: m.get("name", "")
                for m in tags.get("models", [])}
        want = {self.cfg.research_model, self.cfg.worker_model}
        missing = [m for m in want if m.split(":")[0] not in have]
        if missing:
            return False, (f"Ollama is up at {self.host} but these models are not pulled: "
                           f"{', '.join(sorted(missing))}. run "
                           f"{' '.join(f'`ollama pull {m}`' for m in sorted(missing))}.")
        return True, f"Ollama ready at {self.host} ({len(have)} models)"

    def complete(self, budget: Budget, model: str, system: str, prompt: str,
                 max_tokens: int, json_mode: bool = False, stage: str = "",
                 temperature: float | None = None) -> Reply:
        temp = temperature if temperature is not None else (0.2 if json_mode else 0.4)
        payload: dict[str, Any] = {
            "model": model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": prompt}],
            "stream": False,
            "think": self.cfg.think,
            "options": {"num_ctx": self.cfg.num_ctx, "num_predict": max_tokens,
                        "temperature": temp},
        }
        if json_mode:
            payload["format"] = "json"
        r = _post(f"{self.host}/api/chat", payload, {}, self.timeout)
        text = THINK_RE.sub("", r.get("message", {}).get("content", "")).strip()
        budget.add(model, {"in": r.get("prompt_eval_count", len(system + prompt) // 4),
                           "out": r.get("eval_count", len(text) // 4)}, stage)
        return Reply(text)


class OpenAICompatLLM:
    """any free openai-compatible endpoint: lm studio, llama.cpp server, vllm,
    or free hosted tiers (e.g. groq, openrouter ':free' models). stdlib only."""

    def __init__(self, base_url: str, api_key: str = "", timeout: int = 600):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def complete(self, budget: Budget, model: str, system: str, prompt: str,
                 max_tokens: int, json_mode: bool = False, stage: str = "",
                 temperature: float | None = None) -> Reply:
        temp = temperature if temperature is not None else (0.2 if json_mode else 0.4)
        payload: dict[str, Any] = {"model": model, "max_tokens": max_tokens, "temperature": temp,
                   "messages": [{"role": "system", "content": system},
                                {"role": "user", "content": prompt}]}
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        r = _post(f"{self.base_url}/chat/completions", payload, headers, self.timeout)
        text = THINK_RE.sub("", r["choices"][0]["message"].get("content") or "").strip()
        u = r.get("usage") or {}
        budget.add(model, {"in": u.get("prompt_tokens", len(system + prompt) // 4),
                           "out": u.get("completion_tokens", len(text) // 4)}, stage)
        return Reply(text)


class FakeLLM:
    """offline stand-in: lets you wire up a ui and test the pipeline instantly.

    routes on the "ROLE: <name>" first line of the system prompt. grader scores follow
    grade_sequence (one base score per generated candidate; the last one repeats) plus
    jitter (one offset per vote, cycling), so tests can script keep/trash/median paths.
    the default run: 62 kept, 58 trashed + redesign, 91 kept -> target reached."""

    def __init__(self, grade_sequence: tuple[float, ...] = (62, 58, 91),
                 jitter: tuple[float, ...] = (0, 10, -1, 1, 0)):
        self.grades = list(grade_sequence)   # base score per candidate
        self.jitter = list(jitter)           # per-vote noise, exercises the median
        self.n_gen = 0
        self.n_vote = 0

    def complete(self, budget: Budget, model: str, system: str, prompt: str,
                 max_tokens: int, json_mode: bool = False, stage: str = "",
                 temperature: float | None = None) -> Reply:
        budget.add(model, {"in": len(system + prompt) // 4, "out": 50}, stage)
        role = system.split("\n", 1)[0]
        if "answerer" in role:
            return Reply("20% of 80 is 16.")
        if "researcher" in role:
            return Reply("NOTES:\n- fake note about the domain [1]\n- common pitfall: off-by-one [2]")
        if "redesigner" in role:
            return Reply(json.dumps({"steps": ["validate input", "compute", "print result"],
                                     "change_summary": "added validation first"}))
        if "designer" in role:
            return Reply(json.dumps({
                "problem": "fake inner problem",
                "assumptions": ["python 3.10+"],
                "steps": ["parse input", "compute", "print result"],
                "risks": [{"risk": "bad input", "mitigation": "validate"}],
                "deliverables": [{"path": "main.py", "purpose": "solution"},
                                 {"path": "NOTES.md", "purpose": "explanation"}],
                "rubric": [{"criterion": "correct", "weight": 50, "how_to_check": "logic"},
                           {"criterion": "complete", "weight": 30, "how_to_check": "all parts"},
                           {"criterion": "clear", "weight": 20, "how_to_check": "readable"}],
            }))
        if "generator" in role:
            self.n_gen += 1
            self.n_vote = 0
            return Reply("=== FILE: main.py ===\nprint('hello wrold')\n=== END ===\n"
                         "=== FILE: NOTES.md ===\n# notes\nsimple demo.\n=== END ===")
        if "grader" in role:
            base = self.grades[min(self.n_gen, len(self.grades)) - 1]
            g = base + self.jitter[self.n_vote % len(self.jitter)]
            self.n_vote += 1
            s = max(0, min(10, round(g / 10)))
            return Reply(json.dumps({
                "scores": [{"criterion": c, "score": s, "issue": "" if s >= 9 else "needs work"}
                           for c in ("correct", "complete", "clear")],
                "top_issues": [] if s >= 9 else ["handle edge cases"]}))
        if "reviewer" in role:
            return Reply(json.dumps({"edits": [{"path": "main.py", "find": "wrold",
                                                "replace": "world", "reason": "typo"}],
                                     "unfixable": []}))
        return Reply("")


# ---------------------------------------------------------------- parsing

FILE_RE = re.compile(r"^=== FILE: (.+?) ===\n(.*?)\n?=== END ===", re.S | re.M)


def safe_path(p: str) -> str | None:
    """normalize a model-written path to a safe relative one, or None to drop the file.
    rejects empty parts, "..", and drive/stream syntax like "C:" that would escape the
    output folder on windows."""
    p = p.strip().replace("\\", "/").lstrip("/")
    if not p or any(part in ("..", "") or ":" in part for part in p.split("/")):
        return None
    return p


def parse_files(text: str) -> dict[str, str]:
    """pull "=== FILE: path === ... === END ===" blocks out of a model reply.
    unsafe paths are dropped; prose outside the blocks is ignored."""
    out = {}
    for path, body in FILE_RE.findall(text):
        sp = safe_path(path)
        if sp:
            out[sp] = body.rstrip() + "\n"
    return out


def render_files(files: dict[str, str], limit: int | None = None) -> str:
    """inverse of parse_files. files past `limit` chars are listed by name only."""
    parts, total = [], 0
    for path, body in files.items():
        block = f"=== FILE: {path} ===\n{body.rstrip()}\n=== END ==="
        if limit and total + len(block) > limit:
            parts.append(f"=== FILE: {path} === [truncated for length]")
            continue
        parts.append(block)
        total += len(block)
    return "\n".join(parts)


def extract_json(text: str, default: T) -> dict[str, Any] | T:
    """the outermost {...} in a reply, parsed; `default` if there is none or it won't parse.
    small models wrap json in prose or code fences, so this never raises."""
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return default
    try:
        obj = json.loads(m.group(0))
    except json.JSONDecodeError:
        return default
    return obj if isinstance(obj, dict) else default


def noop_emit(stage: str, msg: str) -> None:
    """default Emit: drop progress messages."""


# ---------------------------------------------------------------- static checks (free)

BRACKET_EXT = {".c", ".h", ".cpp", ".hpp", ".cc", ".java", ".js", ".ts", ".go", ".rs",
               ".cs", ".v", ".sv", ".lua", ".json"}
PLACEHOLDER_RE = re.compile(r"\b(TODO|FIXME|TBD|lorem ipsum)\b|your code here", re.I)


def _strip_strings_comments(src: str, ext: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    src = re.sub(r"\"(\\.|[^\"\\\n])*\"", "", src)
    if ext not in (".v", ".sv", ".rs"):  # 4'b0101 and 'a lifetimes are not strings
        src = re.sub(r"'(\\.|[^'\\\n])*'", "", src)
    return src


def static_check(files: dict[str, str]) -> CheckReport:
    """syntax errors = errors, placeholders = warnings. no llm, no cost.
    only files with findings appear in the report; {} means everything passed."""
    import ast
    report: CheckReport = {}
    for path, body in files.items():
        errs: list[str] = []
        warns: list[str] = []
        ext = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
        if ext == ".py":
            try:
                ast.parse(body)
            except SyntaxError as e:
                errs.append(f"python syntax error line {e.lineno}: {e.msg}")
        if ext == ".json":
            try:
                json.loads(body)
            except json.JSONDecodeError as e:
                errs.append(f"invalid json line {e.lineno}: {e.msg}")
        if ext in BRACKET_EXT:
            s = _strip_strings_comments(body, ext)
            for o, c in ("()", "[]", "{}"):
                if s.count(o) != s.count(c):
                    errs.append(f"unbalanced '{o}{c}': {s.count(o)} vs {s.count(c)}")
        if not body.strip():
            errs.append("file is empty")
        for m in PLACEHOLDER_RE.finditer(body):
            warns.append(f"placeholder near: {body[max(0, m.start()-20):m.end()+20]!r}")
            break
        if errs or warns:
            report[path] = FileReport(errors=errs, warnings=warns)
    return report


def check_text(report: CheckReport) -> str:
    """static_check report as prompt/report text."""
    if not report:
        return "all automated checks passed"
    lines = []
    for p, r in report.items():
        lines += [f"{p}: ERROR {e}" for e in r["errors"]]
        lines += [f"{p}: warning {w}" for w in r["warnings"]]
    return "\n".join(lines)


def error_count(report: CheckReport) -> int:
    """errors only; warnings (placeholders) never cost score."""
    return sum(len(r["errors"]) for r in report.values())
