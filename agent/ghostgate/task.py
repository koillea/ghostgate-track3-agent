"""
task.py - the Track 3 task as the agent sees it, loaded from a task.json.

GhostGate publishes its real harness interface with the practice package (1/8/2027).
until then this file is the single adapter: when the official format lands, only
load_task() should need to change.

task.json (paths relative to the task folder):
{
  "top": "secure_reg",                       top module name
  "rtl": ["rtl/secure_reg.v"],               design files (the ones a patch may touch)
  "spec": "spec.md",                         optional: written spec / threat model
  "failure_signature": "witness/signature.txt",  text: failing test log, trace, assertion
  "public_tests": "python tests/run.py",     must PASS before and after the patch
  "witness": "python witness/run.py",        FAILS on the trojaned design; must PASS after
  "area_budget_pct": 1.0,                    patched area may grow at most this much
  "reference": ["ref/secure_reg.v"],         practice only: clean design, never shown to the model
  "answer_key": {"file": "rtl/secure_reg.v", "lines": [26, 27]}   practice only
}
commands run from a copy of the task folder with the candidate's rtl written in place,
and get TOP and RTL (space-separated absolute paths) in the environment.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Task:
    root: Path
    top: str
    rtl: list[str]
    sources: dict[str, str]                      # rel path -> original text
    spec: str = ""
    failure_signature: str = ""
    public_tests: str = ""
    witness: str = ""
    area_budget_pct: float = 1.0
    reference: list[str] = field(default_factory=list)
    answer_key: dict[str, Any] = field(default_factory=dict)
    answer_key_all: dict[str, list[int]] = field(default_factory=dict)   # multi-file trojans


def _read(root: Path, rel: str | None) -> str:
    if not rel:
        return ""
    p = root / rel
    return p.read_text(errors="replace") if p.exists() else ""


def load_task(path: str | Path) -> Task:
    """path is a task folder (containing task.json) or the task.json itself."""
    p = Path(path)
    if p.is_dir():
        p = p / "task.json"
    root = p.parent.resolve()
    j: dict[str, Any] = json.loads(p.read_text())
    rtl = list(j["rtl"])
    return Task(
        root=root,
        top=j["top"],
        rtl=rtl,
        sources={r: (root / r).read_text(errors="replace") for r in rtl},
        spec=_read(root, j.get("spec")),
        failure_signature=_read(root, j.get("failure_signature")),
        public_tests=j.get("public_tests", ""),
        witness=j.get("witness", ""),
        area_budget_pct=float(j.get("area_budget_pct", 1.0)),
        reference=list(j.get("reference", [])),
        answer_key=dict(j.get("answer_key", {})),
        answer_key_all={k: list(v) for k, v in j.get("answer_key_all", {}).items()},
    )
