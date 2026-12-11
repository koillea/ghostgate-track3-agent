"""GhostGate Track 3 mode.

pure-python tests always run. the end-to-end tests need OSS CAD Suite (yosys,
iverilog) and cocotb on PATH and are skipped otherwise, so CI stays green on
machines without the chip tools."""

from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

from agent.core import Budget, Config, Reply
from agent.ghostgate.localize import is_bomb, is_magic, localize, top_level_split
from agent.ghostgate.repair import drop_or_terms, false_compare, rule_patches, tie_trigger
from agent.ghostgate.task import load_task
from agent.ghostgate.track3 import T3Config, Track3Agent, _llm_patch, trojan_lines

PRACTICE = Path(__file__).resolve().parents[1] / "practice" / "track3"
HAVE_TOOLS = all(shutil.which(t) for t in ("yosys", "iverilog", "vvp")) and \
    importlib.util.find_spec("cocotb") is not None
needs_tools = pytest.mark.skipif(not HAVE_TOOLS, reason="OSS CAD Suite / cocotb not installed")


# ------------------------------------------------------------ heuristics

def test_magic_and_bomb_detection() -> None:
    assert is_magic("x == 8'hDE")
    assert not is_magic("x == 8'h00") and not is_magic("x == 8'hFF") and not is_magic("x == 1'b1")
    assert is_bomb("cnt >= 16'd3000") and not is_bomb("cnt == 4'd3")


def test_top_level_split_respects_parens() -> None:
    assert top_level_split("a || (b || c) || d", "||") == ["a", "(b || c)", "d"]


def test_localize_ranks_the_trojan_first() -> None:
    task = load_task(PRACTICE / "secure_reg")
    top = localize(task)[:2]
    assert {s.line for s in top} == {22, 23}


def test_rule_patches() -> None:
    raw = "            if (wr_en && (!locked || (armed && wr_data == 8'hAD)))"
    (new, _), = drop_or_terms(raw, {"armed"})
    assert new.strip() == "if (wr_en && (!locked))"
    t = tie_trigger("            armed <= wr_en && (wr_data == 8'hDE);")
    assert t and t[0].strip() == "armed <= 1'b0;"
    assert tie_trigger("  y <= (uses >= 16'd3000) ? ~r : r;") is None      # payload mux, not a trigger
    (fc, _), = false_compare("assign s = (cfg == 32'hC0FFEE01) ? key[7:0] : normal;")
    assert fc == "assign s = (1'b0) ? key[7:0] : normal;"


def test_patch_apply_diff_and_trojan_lines() -> None:
    task = load_task(PRACTICE / "secure_reg")
    p = rule_patches(task, localize(task))[0]
    assert p.lines() == {"rtl/secure_reg.v": [23]}
    assert "-            if (wr_en && (!locked || (armed" in p.diff(task.sources)
    assert trojan_lines(task, p, localize(task)) == {"rtl/secure_reg.v": [12, 18, 22, 23]}


# ------------------------------------------------------------ llm patch parsing

class ScriptedLLM:
    def __init__(self, reply: dict[str, object]):
        self.reply = reply

    def complete(self, budget: Budget, model: str, system: str, prompt: str, max_tokens: int,
                 json_mode: bool = False, stage: str = "", temperature: float | None = None) -> Reply:
        assert system.startswith("ROLE: track3 repairer") and "Failure signature" in prompt
        budget.add(model, {"in": 100, "out": 20}, stage)
        return Reply(json.dumps(self.reply))


def test_llm_patch_parses_and_validates_edits() -> None:
    task = load_task(PRACTICE / "seq_unlock")
    llm = ScriptedLLM({"why": "streak bypass", "edits": [
        {"file": "secure_reg.v", "line": 23, "new": "            if (wr_en && !locked)"},
        {"file": "rtl/secure_reg.v", "line": 999, "new": "x"},          # out of range: dropped
        {"file": "other.v", "line": 1, "new": "x"}]})                   # unknown file: dropped
    cfg = Config()
    p = _llm_patch(task, llm, Budget(cfg), cfg, localize(task), None, [], 0.2)
    assert p is not None and p.origin == "llm"
    assert p.edits == {"rtl/secure_reg.v": {23: "            if (wr_en && !locked)"}}


# ------------------------------------------------------------ end to end (real tools)

@needs_tools
@pytest.mark.parametrize("case", ["secure_reg", "acc_bomb", "debug_leak", "seq_unlock"])
def test_offline_fixes_practice_trojans(case: str, tmp_path: Path) -> None:
    res = Track3Agent(None, t3=T3Config(cosim_cycles=4000)).run(PRACTICE / case, tmp_path)
    assert res.base.witness_fails and res.base.public_passes
    assert res.best is not None and res.best.grade.score == 100.0
    assert res.practice["equivalent_to_clean_reference"] is True
    assert res.practice["localization_recall"] == 1.0
    assert (tmp_path / "patch.diff").read_text().startswith("--- a/")
    assert json.loads((tmp_path / "report.json").read_text())["root_cause"]


@needs_tools
def test_llm_candidate_is_graded_with_tools(tmp_path: Path) -> None:
    """a design the rules cannot touch (no spec, no magic constants): only the llm patch can fix it."""
    case = tmp_path / "case"
    shutil.copytree(PRACTICE / "seq_unlock", case)
    j = json.loads((case / "task.json").read_text())
    j.pop("spec")
    (case / "task.json").write_text(json.dumps(j))
    llm = ScriptedLLM({"why": "streak counter bypasses the lock", "edits": [
        {"file": "rtl/secure_reg.v", "line": 23, "new": "            if (wr_en && (!locked))"}]})
    res = Track3Agent(llm, t3=T3Config(cosim_cycles=4000, llm_rounds=1)).run(case, tmp_path / "out")
    assert res.best is not None and res.best.patch.origin == "llm"
    assert res.best.grade.parts["witness"] > 0 and res.best.grade.parts["public"] > 0
    assert res.usage["tokens"] == 120
