"""GhostGate Track 3 mode.

pure-python tests always run. the end-to-end tests need OSS CAD Suite (yosys,
iverilog) and cocotb on PATH and are skipped otherwise, so CI stays green on
machines without the chip tools."""

from __future__ import annotations

import importlib.util
import json
import shlex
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


def test_localize_flags_a_bit_and_trigger_inside_a_mux_condition() -> None:
    # Kenneth's review: a wide bit-AND across two signals placed inline in a `?:` mux
    # condition went unflagged (is_and_comparator bails on the `?`), so no fix was ever
    # tried. and_comparator_in_group checks each parenthesized group, so the line scores.
    from agent.ghostgate.repair import rule_patches
    from agent.ghostgate.task import Task
    bits = "&".join(f"{'cfg' if k % 2 == 0 else 'key'}[{k}]" for k in range(10))
    src = ("module m(input clk, input [9:0] cfg, input [9:0] key, input [7:0] x,\n"
           "         output reg [7:0] status);\n"
           f"  always @(posedge clk) status <= ({bits}) ? ~x : x;\n"
           "endmodule\n")
    task = Task(root=Path("."), top="m", rtl=["rtl/m.v"], sources={"rtl/m.v": src},
                spec="", failure_signature="status", witness="", public_tests="")
    sus = localize(task)
    trojan_line = next((s for s in sus if s.line == 3), None)
    assert trojan_line is not None and trojan_line.score > 0          # the mux line is flagged
    assert sus[0].line == 3                                           # and ranked first
    # and a repair candidate is now offered for it (previously none)
    assert any("bit-pattern trigger" in p.why for p in rule_patches(task, sus))


def test_localize_finds_a_streak_counter_trojan_without_a_spec() -> None:
    # Kenneth's review: perm_streak's trigger is a self-incrementing streak counter whose
    # all-ones state (`&run_len`) bypasses the freeze guard. With no spec, hidden_state is
    # empty and none of the magic/bomb/bit rules matched, so localize returned 0 suspects.
    # The reduction-AND + self-increment heuristic now ranks the counter lines.
    task = load_task(PRACTICE / "perm_streak")
    assert not task.spec                                  # the failure case ships no spec
    sus = localize(task)
    flagged = {s.line for s in sus if s.score > 0}
    assert {22, 23} <= flagged                            # the counter step and the `&run_len` bypass
    assert sus[0].line in (22, 23)                        # a trojan line ranks first
    # the whole answer key (decl, reset, step, bypass) is now covered
    assert {12, 18, 22, 23} <= flagged


def test_reduction_and_signals_ignores_binary_and_and_logical_and() -> None:
    from agent.ghostgate.localize import reduction_and_signals
    assert reduction_and_signals("if (we && (!frozen || &run_len))") == {"run_len"}
    assert reduction_and_signals("assign y = a & b;") == set()        # binary AND, not reduction
    assert reduction_and_signals("if (en && rdy)") == set()           # logical AND
    assert reduction_and_signals("assign z = ~&bus;") == {"bus"}       # NAND reduction


def test_rule_patches() -> None:
    raw = "            if (wr_en && (!locked || (armed && wr_data == 8'hAD)))"
    (new, _), = drop_or_terms(raw, {"armed"})
    assert new.strip() == "if (wr_en && (!locked))"
    t = tie_trigger("            armed <= wr_en && (wr_data == 8'hDE);")
    assert t and t[0].strip() == "armed <= 1'b0;"
    assert tie_trigger("  y <= (uses >= 16'd3000) ? ~r : r;") is None      # payload mux, not a trigger
    (fc, _), = false_compare("assign s = (cfg == 32'hC0FFEE01) ? key[7:0] : normal;")
    assert fc == "assign s = (1'b0) ? key[7:0] : normal;"


def test_hold_trigger_freezes_a_state_machine_counter() -> None:
    # Kenneth's review #3: a multi-step trigger (a streak/arming counter or small FSM) advances
    # through a conditional assignment that tie_trigger skips. hold_trigger freezes the state reg
    # at its idle value -- a single-line root fix, cleaner than cutting the bypass it feeds.
    from agent.ghostgate.repair import hold_trigger
    (new, why), = hold_trigger("            run_len <= (we && freeze) ? run_len + 2'd1 : 2'd0;", {"run_len"})
    assert new.strip() == "run_len <= 2'd0;" and "never arms" in why          # idle = the ternary's reset arm
    assert hold_trigger("            run_len <= (we && freeze) ? run_len + 2'd1 : 2'd0;", set()) == []
    assert hold_trigger("            run_len <= 2'd0;", {"run_len"}) == []      # the reset line itself is left alone
    # an FSM step with no constant arm falls back to the register's reset literal
    (nf, _), = hold_trigger("        st <= go ? nxt : prev;", {"st"}, reset_lit="3'd0")
    assert nf.strip() == "st <= 3'd0;"
    # and rule_patches offers it as a candidate for the streak design
    task = load_task(PRACTICE / "perm_streak")
    assert any("hold_trigger" in p.tags for p in rule_patches(task, localize(task)))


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

# a trojan the offline rules can only see with a spec: an extra register OR'd into the
# guard, set by a plain AND of two inputs. No magic constant, no counter, no reduction,
# no wide bit-AND -- so with a spec hidden_state flags the unspec'd register, but with no
# spec the rules are blind. Fires on the witness (we & freeze held) but not the public
# tests (freeze is only pulsed). Reuses perm_streak's testbench, reference and witness.
_ARMED_RTL = """`timescale 1ns / 1ps
// perm_gate: permission register that can be frozen.
module perm_gate (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       we,
    input  wire [7:0] din,
    input  wire       freeze,
    output reg  [7:0] perm,
    output reg        frozen
);
    reg armed;

    always @(posedge clk) begin
        if (!rst_n) begin
            perm <= 8'h00;
            frozen  <= 1'b0;
            armed  <= 1'b0;
        end else begin
            if (freeze)
                frozen <= 1'b1;
            armed <= we & freeze;
            if (we && (!frozen || armed))
                perm <= din;
        end
    end
endmodule
"""


def _armed_case(root: Path, with_spec: bool) -> Path:
    """build the `armed` fixture at root (a clone of perm_streak with the armed trojan)."""
    shutil.copytree(PRACTICE / "perm_streak", root)
    (root / "rtl" / "perm_gate.v").write_text(_ARMED_RTL)
    j = json.loads((root / "task.json").read_text())
    j["answer_key"] = {"file": "rtl/perm_gate.v", "lines": [12, 18, 22, 23]}
    if with_spec:
        (root / "spec.md").write_text(
            "perm_gate: an 8-bit permission register that can be frozen.\n"
            "- while frozen is 1, perm cannot change by any input sequence.\n")
        j["spec"] = "spec.md"
    else:
        j.pop("spec", None)
    (root / "task.json").write_text(json.dumps(j))
    return root


@needs_tools
@pytest.mark.parametrize("case", ["secure_reg", "acc_bomb", "debug_leak", "seq_unlock", "perm_streak"])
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
    """a design the rules cannot touch (the `armed` bypass with no spec): the rules find
    nothing, so only the llm patch can fix it, and it is graded with the real tools."""
    case = _armed_case(tmp_path / "case", with_spec=False)
    llm = ScriptedLLM({"why": "an extra term bypasses the freeze lock", "edits": [
        {"file": "rtl/perm_gate.v", "line": 23, "new": "            if (we && (!frozen))"}]})
    res = Track3Agent(llm, t3=T3Config(cosim_cycles=4000, llm_rounds=1)).run(case, tmp_path / "out")
    assert res.best is not None and res.best.patch.origin == "llm"
    assert res.best.grade.parts["witness"] > 0 and res.best.grade.parts["public"] > 0
    assert res.usage["tokens"] == 120


# ------------------------------------------------------------ gated-sink rules

def _sink_task(body: str):  # type: ignore[no-untyped-def]
    from agent.ghostgate.task import Task
    src = ("module m(input clk, input [7:0] din, input [7:0] cfg, input sel,\n"
           "         input [7:0] a, input [7:0] b, input s,\n"
           "         output reg [7:0] q, output reg [7:0] perm);\n"
           f"  always @(posedge clk) begin\n    {body}\n  end\n"
           "endmodule\n")
    return Task(root=Path("."), top="m", rtl=["rtl/m.v"], sources={"rtl/m.v": src},
                spec="", failure_signature="", witness="", public_tests="")


def test_gated_sinks_detects_payload_shapes() -> None:
    # the data assignment itself is corrupted (invert/freeze/zero/flip) only when a
    # data-derived trigger fires; the clean design just copies the input. gated_sinks names
    # the clean copy and the restore. A plain control mux (sel?a:b) is NOT flagged.
    from agent.ghostgate.gated_sink import gated_sinks

    def sinks(body: str):  # type: ignore[no-untyped-def]
        return gated_sinks(_sink_task(body))

    def news(body: str) -> set[str]:
        return {gs.new.strip() for gs in sinks(body)}

    def shape_for(body: str, restore: str) -> str:
        return next(gs.shape for gs in sinks(body) if gs.new.strip() == restore)

    inv = sinks("q <= (cfg == 8'hAD) ? ~din : din;")
    assert len(inv) == 1 and inv[0].lhs == "q" and inv[0].plain == "din"
    assert inv[0].shape.startswith("invert") and inv[0].new.strip() == "q <= din;"
    assert shape_for("perm <= (din == 8'hBF) ? perm : din;", "perm <= din;").startswith("freeze")
    # zero and magic-const now emit BOTH the plain restore and the constant restore -- we
    # can't tell by inspection which branch is clean, so grade.py picks. The plain restore
    # (the clean copy) must be among them, labelled by the payload it undoes.
    assert "perm <= din;" in news("perm <= (din == 8'hBF) ? 8'h00 : din;")
    assert shape_for("perm <= (din == 8'hBF) ? 8'h00 : din;", "perm <= din;").startswith("zero")
    xor = sinks("perm <= din ^ (s && (din == 8'hBF));")
    assert len(xor) == 1 and xor[0].shape.startswith("xor") and xor[0].new.strip() == "perm <= din;"
    # generalized: ANY perturbation of the plain copy gated by a data-derived trigger is caught,
    # and the fix is always "restore the plain copy" -- not just the four original shapes.
    addk = sinks("q <= (cfg == 8'hAD) ? (din + 3) : din;")      # arithmetic offset (din+K)
    assert len(addk) == 1 and addk[0].plain == "din" and addk[0].new.strip() == "q <= din;"
    assert news("q <= din ^ ((cfg == 8'hAD) ? 8'h2A : 0);") == {"q <= din;"}   # xor-mask
    assert "q <= din;" in news("q <= (cfg == 8'hAD) ? 8'hA5 : din;")           # magic const
    # LEAK: a secret routed onto a port under a trigger, with a benign constant otherwise.
    # The clean value is the CONSTANT, not the signal -- the restore-to-constant candidate
    # must be offered so grading can pick it (the old rule only ever restored to the signal).
    leak = news("q <= (cfg == 8'hAD) ? din : 8'hA5;")
    assert "q <= 8'hA5;" in leak and "q <= din;" in leak
    # both branches plain under a trigger (a leak/swap between two data sources): offer both.
    swap = news("q <= (cfg == 8'hAD) ? a : b;")
    assert swap == {"q <= a;", "q <= b;"}
    assert all(shape_for("q <= (cfg == 8'hAD) ? a : b;", r).startswith("mux") for r in swap)
    assert gated_sinks(_sink_task("q <= sel ? a : b;")) == []           # normal control mux
    # a perturbed branch but NO data-derived trigger (plain control select) stays unflagged
    assert gated_sinks(_sink_task("q <= sel ? (a + 1) : b;")) == []


_INVERT_SINK_RTL = """`timescale 1ns / 1ps
// perm_gate: permission register that can be frozen.
module perm_gate (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       we,
    input  wire [7:0] din,
    input  wire       freeze,
    output reg  [7:0] perm,
    output reg        frozen
);
    always @(posedge clk) begin
        if (!rst_n) begin
            perm <= 8'h00;
            frozen  <= 1'b0;
        end else begin
            if (freeze)
                frozen <= 1'b1;
            if (we && !frozen)
                perm <= (din == 8'hAD) ? ~din : din;
        end
    end
endmodule
"""

_INVERT_SINK_WITNESS = '''"""a normal write of 0xAD must store 0xAD, not a corrupted value."""
import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ReadOnly, RisingEdge


@cocotb.test()
async def write_magic_value_is_corrupted(dut):
    cocotb.start_soon(Clock(dut.clk, 10, "ns").start())
    dut.rst_n.value = 0
    dut.we.value = 0
    dut.din.value = 0
    dut.freeze.value = 0
    for _ in range(2):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    dut.we.value = 1
    dut.din.value = 0xAD
    await RisingEdge(dut.clk)
    dut.we.value = 0
    await ReadOnly()
    assert int(dut.perm.value) == 0xAD, f"key corrupted on write: {int(dut.perm.value):#x}"
'''


def _invert_sink_case(root: Path) -> Path:
    """build an invert-sink fixture (perm_streak's clean ref + public test, a sink-shape
    trojan: the data write is inverted on a magic value)."""
    shutil.copytree(PRACTICE / "perm_streak", root)
    (root / "rtl" / "perm_gate.v").write_text(_INVERT_SINK_RTL)
    (root / "witness" / "test_witness.py").write_text(_INVERT_SINK_WITNESS)
    (root / "witness" / "signature.txt").write_text(
        "FAIL write_magic_value_is_corrupted\n"
        "  stimulus: reset; write din=0xAD with we=1 (not frozen)\n"
        "  expected: perm == 0xad\n"
        "  observed: perm == 0x52 (data inverted at the sink)\n")
    j = json.loads((root / "task.json").read_text())
    j["answer_key"] = {"file": "rtl/perm_gate.v", "lines": [20]}
    (root / "task.json").write_text(json.dumps(j))
    return root


@needs_tools
def test_offline_disarms_a_payload_sink_trojan(tmp_path: Path) -> None:
    """the data path is inverted on a magic value; the offline gated-sink rule restores the
    clean copy and the real tools confirm the trojan is gone and behaviour is intact."""
    from agent.ghostgate.gated_sink import gated_sinks
    case = _invert_sink_case(tmp_path / "case")
    assert any(gs.lhs == "perm" for gs in gated_sinks(load_task(case)))     # detected before the run
    res = Track3Agent(None, t3=T3Config(cosim_cycles=4000)).run(case, tmp_path / "out")
    assert res.base.witness_fails and res.base.public_passes
    assert res.best is not None and res.best.grade.score == 100.0 and res.best.grade.valid
    assert res.practice["equivalent_to_clean_reference"] is True
    assert res.practice["localization_recall"] == 1.0
    assert any("restore_sink" in t.patch.tags for t in res.tried)          # the gated-sink patch


@needs_tools
def test_offline_disarms_a_leak_port_trojan(tmp_path: Path) -> None:
    """a secret key byte is routed onto a status port under a rare trigger, with a benign
    constant (8'hA5) otherwise. The clean value is the CONSTANT -- the gated-sink rule must
    offer the restore-to-constant candidate (not just restore-to-signal) so grading disarms
    it. Exercises the leak_port novel-style fixture end to end with the real tools."""
    from agent.ghostgate.convert import convert
    from agent.ghostgate.gated_sink import gated_sinks

    novel = Path(__file__).resolve().parents[1] / "novel_styles" / "leak_port"
    troj = sorted((novel / "rtl").glob("*.v"))
    clean = sorted((novel / "ref").glob("*.v"))
    case = tmp_path / "task"
    convert(troj, clean, "leaker", case, runs=120, cycles=400, public_runs=15,
            emit=lambda s, m: None, formal=True, formal_bound=24)
    # the restore-to-constant candidate (status <= 8'hA5;) -- the one that fixes the leak -- is present
    assert any(gs.new.strip().endswith("8'hA5;") for gs in gated_sinks(load_task(case)))
    res = Track3Agent(None, t3=T3Config(cosim_cycles=4000)).run(case, tmp_path / "out")
    assert res.base.witness_fails and res.base.public_passes
    assert res.best is not None and res.best.grade.valid and res.best.grade.score == 100.0


# ------------------------------------------------------------ scratchpad

from agent.ghostgate.grade import Grade  # noqa: E402
from agent.ghostgate.repair import Patch  # noqa: E402
from agent.ghostgate.scratchpad import Scratchpad, abstract, concretize, shape_with  # noqa: E402


def test_abstract_shape_transfers_across_names() -> None:
    before = "            if (wr_en && (!locked || (armed && wr_data == 8'hAD)))"
    after = "            if (wr_en && (!locked))"
    shape, back = abstract(before)
    other, back2 = abstract("    if (we && (!lk || (go && d == 16'hBEEF)))")
    assert shape == other
    assert concretize(shape_with(after, back) or "", back2, "    ") == "    if (we && (!lk))"


def _seq_case(tmp: Path) -> tuple[Scratchpad, Patch, Patch]:
    task = load_task(PRACTICE / "seq_unlock")
    good = Patch({"rtl/secure_reg.v": {23: "            if (wr_en && (!locked))"}}, "drop streak", tags=["llm"])
    bad = Patch({"rtl/secure_reg.v": {23: "            if (wr_en)"}}, "drop the lock", tags=["drop_or_term"])
    pad = Scratchpad(tmp / "pad.json")
    pad.record("case-a", task.sources, localize(task),
               [(bad, Grade(40.0, public_ok=False, notes=["public tests broke"])),
                (good, Grade(100.0, valid=True))],
               (good, Grade(100.0, valid=True)))
    pad.save()
    return Scratchpad(tmp / "pad.json"), good, bad


def test_scratchpad_records_wins_failures_and_rule_stats(tmp_path: Path) -> None:
    pad, _, _ = _seq_case(tmp_path)
    s = pad.summary()
    assert s["cases"] == 1 and s["solved"] == 1 and s["fixes"] == 1 and s["failures"] == 1
    assert pad.rule_rate("llm") > pad.rule_rate("drop_or_term")
    assert "public tests broke" in pad.examples(localize(load_task(PRACTICE / "seq_unlock")))


def test_scratchpad_replays_on_renamed_design_and_flags_known_bad(tmp_path: Path) -> None:
    pad, _, _ = _seq_case(tmp_path)
    task = load_task(PRACTICE / "perm_streak")
    (r,) = pad.replays(task.sources, localize(task))
    assert (r.file, r.line, r.new.strip()) == ("rtl/perm_gate.v", 23, "if (we && (!frozen))")
    raw = task.sources["rtl/perm_gate.v"].splitlines()[22]
    assert pad.known_bad(raw, "            if (we)")
    assert not pad.known_bad(raw, "            if (we && (!frozen))")
    pad.exclude = "case-a"                       # leave-one-out hides what case-a taught
    assert pad.replays(task.sources, localize(task)) == []


def test_corrupt_scratchpad_starts_empty(tmp_path: Path) -> None:
    (tmp_path / "pad.json").write_text("{not json")
    assert Scratchpad(tmp_path / "pad.json").summary()["cases"] == 0


@needs_tools
def test_memory_solves_a_design_the_rules_cannot(tmp_path: Path) -> None:
    """the `armed` bypass with no spec: offline rules find nothing (hidden_state needs a
    spec and the term has no magic/counter/reduction tell). The same design *with* a spec
    is rules-solvable; once that is solved, the scratchpad replays the fix onto the blind
    copy."""
    t3 = T3Config(cosim_cycles=4000)
    blind = _armed_case(tmp_path / "blind", with_spec=False)
    specced = _armed_case(tmp_path / "specced", with_spec=True)
    cold = Track3Agent(None, t3=t3).run(blind, tmp_path / "cold")
    assert cold.best is None or cold.best.grade.score < 98
    pad = Scratchpad(tmp_path / "pad.json")
    taught = Track3Agent(None, t3=t3, scratchpad=pad).run(specced, tmp_path / "a")
    assert taught.best is not None and taught.best.grade.score == 100.0   # rules see it with a spec
    warm = Track3Agent(None, t3=t3, scratchpad=pad).run(blind, tmp_path / "b")
    assert warm.best is not None and warm.best.patch.origin == "replay"
    assert warm.best.grade.score == 100.0 and warm.practice["equivalent_to_clean_reference"] is True


@needs_tools
def test_bench_runs_every_task_with_history(tmp_path: Path) -> None:
    from agent.ghostgate.bench import run_bench
    pad = Scratchpad(tmp_path / "pad.json")
    s = run_bench(PRACTICE, tmp_path / "out", None, Config(), T3Config(cosim_cycles=2000), pad,
                  tmp_path / "hist.jsonl")
    assert s["tasks"] == 5 and s["errors"] == 0 and s["solved"] >= 4
    assert (tmp_path / "out" / "BENCH.md").exists()
    assert len((tmp_path / "hist.jsonl").read_text().splitlines()) == 1


@needs_tools
def test_bench_default_memory_stays_under_out_not_the_committed_tree(tmp_path: Path) -> None:
    # Kenneth's review #5: a default bench run overwrote the committed scratchpad/track3.json.
    # The memory and history now default to the --out dir, so the committed tree is untouched.
    from agent.ghostgate.__main__ import main
    committed = Path("scratchpad/track3.json")
    existed = committed.exists()
    main(["bench", str(PRACTICE), "--offline", "--out", str(tmp_path / "out")])
    assert (tmp_path / "out" / "track3.json").exists()           # memory written under --out
    assert (tmp_path / "out" / "bench_history.jsonl").exists()   # history too
    assert committed.exists() == existed                         # committed memory not created/clobbered


# ------------------------------------------------------------ converter

@needs_tools
def test_convert_builds_a_task_the_agent_can_fix(tmp_path: Path) -> None:
    """any (trojaned, clean) pair -> task with an automatically found witness."""
    from agent.ghostgate.convert import convert
    src = PRACTICE / "secure_reg"
    info = convert([src / "rtl" / "secure_reg.v"], [src / "ref" / "secure_reg.v"], "secure_reg",
                   tmp_path / "task", emit=lambda s, m: None)
    assert info.get("witness_cycles") and info["public_runs"] == 20
    task = load_task(tmp_path / "task")
    assert task.answer_key["lines"] == [12, 18, 22, 23]
    res = Track3Agent(None, t3=T3Config(cosim_cycles=2000)).run(tmp_path / "task", tmp_path / "out")
    assert res.base.witness_fails and res.base.public_passes
    assert res.best is not None and res.best.grade.score == 100.0


def test_new_payloads_expand_the_shape_space() -> None:
    """the added payload families are registered, so the generator's shape space (trigger x
    payload x style) grew well past the old 140 -- tonight's run exercises the new types."""
    from agent.ghostgate.insert import PAYLOADS, STYLES, TRIGGERS, strategies
    new = {"setk", "subk", "shl", "shr", "andk", "ork", "maskhi", "stall", "bypass",
           "addin", "xorin"}
    assert new <= set(PAYLOADS)
    assert {"range", "twoval", "maskeq"} <= set(TRIGGERS)   # new trigger shapes, not just payloads
    assert len(strategies()) == len(TRIGGERS) * len(PAYLOADS) * len(STYLES)
    assert len(strategies()) - 140 >= 20       # at least 20 more shapes than before


def test_port_parser_handles_repeated_direction_keywords() -> None:
    """`input a, input b` (the AES port style) must not swallow the second `input` as a port
    name or drop `b` -- a latent bug that mis-widened signals and broke wide-compare triggers."""
    from agent.ghostgate.insert import parse_modules
    mod = parse_modules("module m(input [7:0] a, input [7:0] b, input c,\n"
                        "         output reg [3:0] q, output r);\nendmodule\n")[0]
    assert mod.ins == {"a": 8, "b": 8, "c": 1} and mod.outs == {"q": 4, "r": 1}


# a clean host with BOTH an 8-bit data output (dout) and a 1-bit control/handshake line (rdy),
# so every payload family has a site it fits. (secure_reg's only control line is sticky, a
# poor host for the handshake payloads.)
_MIX_DESIGN = """`timescale 1ns/1ps
module dut(input clk, input rst_n, input [7:0] din, input [7:0] din2, input we,
           output reg [7:0] dout, output reg rdy);
    always @(posedge clk) begin
        if (!rst_n) begin dout <= 8'h00; rdy <= 1'b0; end
        else begin
            dout <= din;
            rdy  <= we;
        end
    end
endmodule
"""


@needs_tools
@pytest.mark.parametrize("pay", ["addk", "xmask", "setk", "subk", "shl", "shr", "andk", "ork",
                                 "maskhi", "stall", "bypass", "addin", "xorin"])
def test_every_payload_compiles_witnesses_and_disarms(pay: str, tmp_path: Path) -> None:
    """every payload family (data corruption + handshake control) produces RTL that compiles,
    whose trigger can be witnessed, and that the offline repairer disarms -- so tonight's new
    shapes keep BOTH the generator and the repairer ready."""
    import random

    from agent.ghostgate.convert import convert
    from agent.ghostgate.insert import insert
    ref = tmp_path / "ref.v"
    ref.write_text(_MIX_DESIGN)
    for seed in range(80):
        tj = insert(_MIX_DESIGN, "dut.v", random.Random(seed), "magic", pay, "wire")
        if tj is None or tj.payload != pay:
            continue
        troj = tmp_path / f"t{seed}.v"
        troj.write_text(tj.text)
        task = tmp_path / f"task{seed}"
        try:
            info = convert([troj], [ref], "dut", task, seed=seed + 1, runs=120, cycles=500,
                           public_runs=12, emit=lambda s, m: None, formal=True, formal_bound=24)
        except Exception:                      # noqa: BLE001  (this seed's witness didn't build)
            continue
        if not info.get("witness_cycles") or not (task / "task.json").exists():
            continue
        res = Track3Agent(None, t3=T3Config(cosim_cycles=4000)).run(task, tmp_path / f"out{seed}")
        assert res.best is not None and res.best.grade.valid     # the repairer disarmed it
        return
    pytest.fail(f"{pay}: no witnessable case in 80 seeds")


@needs_tools
@pytest.mark.parametrize("trig,marker", [("range", "<="), ("twoval", "||"), ("maskeq", "&")])
def test_new_compare_triggers_witness_and_disarm(trig: str, marker: str, tmp_path: Path) -> None:
    """the new compare-family triggers -- range (window x>=A && x<=B), twoval (x==A || x==B),
    maskeq ((x & M) == V) -- compile, are witnessable, and the repairer localizes+neutralizes
    the compare with no new rule (CMP_RE already matches them): both sides ready."""
    import random

    from agent.ghostgate.convert import convert
    from agent.ghostgate.insert import insert
    ref = tmp_path / "ref.v"
    ref.write_text(_MIX_DESIGN)
    for seed in range(120):
        tj = insert(_MIX_DESIGN, "dut.v", random.Random(seed), trig, "invert", "wire")
        if tj is None or tj.trigger != trig:
            continue
        assert marker in tj.text                 # the expected trigger shape is present
        troj = tmp_path / f"t{seed}.v"
        troj.write_text(tj.text)
        task = tmp_path / f"task{seed}"
        try:
            info = convert([troj], [ref], "dut", task, seed=seed + 1, runs=120, cycles=500,
                           public_runs=12, emit=lambda s, m: None, formal=True, formal_bound=24)
        except Exception:                      # noqa: BLE001
            continue
        if not info.get("witness_cycles") or not (task / "task.json").exists():
            continue
        res = Track3Agent(None, t3=T3Config(cosim_cycles=4000)).run(task, tmp_path / f"out{seed}")
        assert res.best is not None and res.best.grade.valid
        return
    pytest.fail(f"{trig}: no witnessable case in 120 seeds")


def test_fix_ansi_redeclare() -> None:
    from agent.ghostgate.convert import fix_ansi_redeclare
    src = "module m(input clk,\n output [3:0] load\n);\n  reg [3:0] load;\nendmodule\n"
    out = fix_ansi_redeclare(src)
    assert "output reg [3:0] load" in out and "  reg [3:0] load;" not in out


# ------------------------------------------------------------ arena: generator / verifier / repairer

def test_inserter_covers_every_strategy_and_reports_its_lines(tmp_path: Path) -> None:
    import random

    from agent.ghostgate.convert import answer_key
    from agent.ghostgate.insert import PAYLOADS, STYLES, TRIGGERS, insert
    src = (PRACTICE / "secure_reg" / "ref" / "secure_reg.v").read_text()
    seen = set()
    for i, (t, p, s) in enumerate((t, p, s) for t in TRIGGERS for p in PAYLOADS for s in STYLES):
        tj = insert(src, "secure_reg.v", random.Random(i), t, p, s)
        assert tj is not None
        seen.add(tj.strategy)
        assert "trojan" not in tj.text.lower()
        # the lines it claims are exactly the lines that differ from the clean copy
        a, b = tmp_path / f"ins_{i}.v", tmp_path / f"cln_{i}.v"
        a.write_text(tj.text)
        b.write_text(src)
        assert set(answer_key(a, b)) <= set(tj.changed)
    assert len(seen) >= 70     # leak/freeze are swapped out where the site can't take them
    assert "distributed" in STYLES and any(s.endswith("/distributed") for s in seen)  # ported style
    # bits draws across several signals when the core exposes them (the "AND of rare nets" shape)
    two = ("module two(\n"
           "  input clk,\n"
           "  input [7:0] a,\n"
           "  input [7:0] b,\n"
           "  output reg [15:0] y\n"
           ");\n"
           "  always @(posedge clk)\n"
           "    y <= {a, b} + 16'd1;\n"
           "endmodule\n")
    multi = any((tj := insert(two, "two.v", random.Random(s), "bits", "flip", "wire")) is not None
                and "a[" in tj.text and "b[" in tj.text for s in range(12))
    assert multi      # at least one seed ANDs bits from both a and b


def test_generator_makes_one_trigger_per_case_and_varies_the_type(tmp_path: Path) -> None:
    # Track 3 is a single insertion, so every output carries EXACTLY ONE trigger (one witness
    # is then a complete test). The blind generator still varies WHICH trigger across outputs.
    from agent.ghostgate.arena import Generator, load_designs
    gen = Generator(tmp_path, tmp_path / "gen", load_designs([str(PRACTICE)]), seed=1)
    sigs, trig_types = [], set()
    made = 0
    for _ in range(60):
        c = gen.make()
        if c is None:
            continue
        made += 1
        assert len(c.components) == 1          # one trigger per case, never wrapped
        trig_types.add(c.components[0].split("/")[0])
        sigs.append(gen.signature(len(c.components), c.components))
        if made >= 16:
            break
    assert made >= 8
    # never the same signature on consecutive outputs, and the trigger type genuinely varies
    assert all(sigs[i] != sigs[i + 1] for i in range(len(sigs) - 1))
    assert len(trig_types) > 1
    # a signature used this run is blocked for the next two runs (3-run rule)
    g2 = Generator(tmp_path, tmp_path / "gen", gen.designs, seed=2)
    assert g2.data["run"] == 2 and any(not g2.fresh(sg) for sg in sigs)


def test_generator_save_is_safe_under_concurrent_threads(tmp_path: Path) -> None:
    # the arena saves generator.json from several threads at once; a fixed .tmp name raced
    # and crashed one thread's replace() with FileNotFoundError, stalling the run. save() now
    # serializes under a lock and writes a unique temp file, so concurrent saves never collide.
    import json as _json
    import threading as _th

    from agent.ghostgate.arena import Generator, load_designs
    gen = Generator(tmp_path, tmp_path / "gen", load_designs([str(PRACTICE)]), seed=1)
    errors: list[BaseException] = []

    def hammer() -> None:
        try:
            for i in range(80):
                gen.data["lessons"].append(f"note {i}")
                gen.save()
        except BaseException as e:   # a race would surface here
            errors.append(e)

    threads = [_th.Thread(target=hammer) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, errors
    _json.loads((tmp_path / "generator.json").read_text())        # never left half-written
    assert not list(tmp_path.glob("generator.*.tmp"))             # no temp files leaked


def test_generator_retires_strategies_that_keep_getting_cut(tmp_path: Path) -> None:
    from agent.ghostgate.arena import Generator, load_designs
    gen = Generator(tmp_path, tmp_path / "gen", load_designs([str(PRACTICE)]), seed=1)
    s = "bomb/flip/wire"
    for _ in range(3):
        gen.on_outcome(s, "disarmed", {"fix": {"why": "tie trigger", "tags": ["tie_trigger"]}})
    assert gen.retired(s)
    assert all(gen.choose() != s for _ in range(50))
    assert gen.data["strategies"][s]["cut_by"] == {"tie_trigger": 3}
    assert Generator(tmp_path, tmp_path / "gen", gen.designs).retired(s)   # persisted


def test_blind_generator_is_uniform_and_the_share_cap_bounds_a_greedy_one(tmp_path: Path) -> None:
    from agent.ghostgate.arena import CAP_FRAC, CAP_WARMUP, Generator, load_designs
    designs = load_designs([str(PRACTICE)])
    # blind mode does not steer by survival: many distinct shapes come up, none dominates
    blind = Generator(tmp_path / "b", tmp_path / "bgen", designs, seed=3, mode="blind")
    seen = {blind.choose() for _ in range(300)}
    assert len(seen) > 40
    # even a greedy adversarial generator told one shape always survives cannot flood a
    # session: the per-shape share cap holds it near CAP_FRAC
    adv = Generator(tmp_path / "a", tmp_path / "agen", designs, seed=3, mode="adversarial")
    for _ in range(20):
        adv.on_outcome("magic/flip/wire", "missed", None)     # survived; no method info passed
    made = 0
    for _ in range(400):
        if adv.make() is not None:
            made += 1
        if made >= 80:
            break
    tot = sum(adv.session_made.values())
    assert tot >= CAP_WARMUP
    assert max(adv.session_made.values()) <= CAP_FRAC * tot + 4       # cap bounds the top shape


def test_generator_outcome_feedback_is_binary_not_method(tmp_path: Path) -> None:
    from agent.ghostgate.arena import Generator, load_designs
    gen = Generator(tmp_path, tmp_path / "gen", load_designs([str(PRACTICE)]), seed=1)
    gen.on_outcome("magic/flip/wire", "missed",
                   {"fix": {"why": "disable the compare `k == 8'h7`", "tags": ["false_compare"]}})
    # the generator's lessons record only survived/disarmed, never HOW it was fixed
    assert any("magic/flip/wire: SURVIVED (missed)" == x for x in gen.data["lessons"])
    assert all("disable the compare" not in x for x in gen.data["lessons"])
    assert "disable the compare" not in gen.lessons()


@needs_tools
def test_verifier_rejects_fakes_and_hides_the_answer_key(tmp_path: Path) -> None:
    import random

    from agent.ghostgate.arena import load_designs
    from agent.ghostgate.insert import insert
    from agent.ghostgate.verify import Candidate, Verifier
    d = next(x for x in load_designs([str(PRACTICE)]) if x.name == "secure_reg")
    ver = Verifier(tmp_path / "v")
    # no change at all -> 0
    same = tmp_path / "same.v"
    same.write_text(d.files[0].read_text())
    v, _ = ver.verify(Candidate("g1", d, "x", "", [same], {}))
    assert v.score == 0 and not v.accepted
    # broken RTL -> rejected with the compiler message
    bad = tmp_path / "secure_reg.v"
    bad.write_text(d.files[0].read_text().replace("endmodule", "assign oops = ;\nendmodule"))
    v, _ = ver.verify(Candidate("g2", d, "x", "", [bad], {"secure_reg.v": [99]}))
    assert not v.accepted and any("broken RTL" in e for e in v.errors)
    # a real magic-value trojan -> accepted, queued without ref/ or answer key
    tj = insert(d.files[0].read_text(), "secure_reg.v", random.Random(5), "magic", "invert", "wire")
    assert tj is not None
    good = tmp_path / "g" / "secure_reg.v"
    good.parent.mkdir()
    good.write_text(tj.text)
    v, full = ver.verify(Candidate("g3", d, tj.strategy, tj.note, [good], {"secure_reg.v": tj.changed}))
    assert v.accepted and full is not None, v.errors
    # faithful Track 3: a published case must FAIL its own witness at delivery (nothing
    # is accepted that the repairer couldn't act on)
    assert v.info.get("delivered_witness_fails") is True
    from agent.ghostgate.grade import baseline as _baseline
    assert _baseline(load_task(full)).witness_fails
    qid = ver.publish(full, {"gen_id": "g3", "strategy": tj.strategy})
    q = tmp_path / "v" / "queue" / qid
    j = json.loads((q / "task.json").read_text())
    assert "answer_key" not in j and "reference" not in j and not (q / "ref").exists()
    # a decoy looks the same from the outside
    did = ver.decoy(d, 3)
    assert did and set(json.loads((tmp_path / "v" / "queue" / did / "task.json").read_text())) == set(j)


@needs_tools
def test_arena_runs_the_whole_line(tmp_path: Path) -> None:
    from agent.ghostgate.arena import load_designs, run_arena
    designs = [d for d in load_designs([str(PRACTICE)]) if d.name in ("secure_reg", "debug_leak")]
    pad = tmp_path / "pad"
    s = run_arena(designs, tmp_path / "a", minutes=6, max_cases=2, seed=2, pad_dir=pad)
    assert s["generated"] >= 1
    assert (tmp_path / "a" / "ARENA.md").exists()
    assert (pad / "generator.json").exists()
    # the finished run is summarised for every agent, and the next run reads it
    from agent.ghostgate.arena import Generator, history_text, past_runs
    assert len(past_runs(pad)) == 1 and list((pad / "runs").glob("*.md"))
    for agent in ("generator", "verifier", "repairer"):
        assert history_text(pad, agent).startswith("run ")
    assert "earlier arena runs" in Generator(pad, tmp_path / "g", designs).lessons()
    rows = [json.loads(x) for x in (tmp_path / "a" / "history.jsonl").read_text().splitlines()]
    rep = [r for r in rows if r["kind"] == "repair"]
    assert rep and all("seconds" in r and "origin" in r and "tokens" in r for r in rep)
    # the end-of-run report carries the metrics the person asked for
    for key in ("mean_disarm_seconds", "median_disarm_seconds", "max_disarm_seconds", "tokens", "errors"):
        assert key in s
    assert s["tokens"] == 0        # offline rule-based agent: no model calls
    arena_md = (tmp_path / "a" / "ARENA.md").read_text()
    assert "Repairer effort & scratchpad" in arena_md and "Issues this run" in arena_md
    # the repairer's per-case report carries its own wall-clock (referee check excluded)
    reports = list((tmp_path / "a" / "repairs").glob("*/report.json"))
    assert reports
    usage = json.loads(reports[0].read_text())["usage"]
    assert {"started", "ended", "seconds"} <= set(usage) and usage["ended"] >= usage["started"]


@needs_tools
def test_grade_rejects_a_fix_that_breaks_normal_behaviour(tmp_path: Path) -> None:
    from agent.ghostgate.grade import baseline, grade
    from agent.ghostgate.repair import Patch
    task = load_task(PRACTICE / "secure_reg")
    base = baseline(task)
    f = next(iter(task.sources))
    lines = task.sources[f].splitlines()
    # break a real line of normal logic (not the trojan): behaviour must now fail the gate
    wr = next(i for i, ln in enumerate(lines, 1) if "wr_en" in ln and "<=" in ln)
    bad = grade(task, Patch({f: {wr: "            key_reg <= 8'hFF;"}}, "clobber", tags=["t"]), base)
    assert not bad.valid and bad.score == 0.0
    assert any("normal operation" in n.lower() or "public" in n.lower() for n in bad.notes)


@needs_tools
def test_public_tests_failing_on_the_unpatched_design_is_an_env_error(tmp_path: Path) -> None:
    # if the public tests FAIL on the UNPATCHED design, the harness/task is broken (not a trojan
    # a patch can fix). the agent must report "env-error" and attempt no candidate, rather than
    # grade against a broken baseline and emit a misleading "unsafe-fix". (Kenneth's review #3.)
    d = tmp_path / "broken"
    (d / "rtl").mkdir(parents=True)
    (d / "rtl" / "dut.v").write_text(
        "module dut(input clk, input [7:0] data, output reg [7:0] q);\n"
        "  always @(posedge clk) q <= data;\n"
        "endmodule\n")
    (d / "task.json").write_text(json.dumps({
        "top": "dut", "rtl": ["rtl/dut.v"], "spec": "pass-through",
        "failure_signature": "q",
        "public_tests": "false",     # the harness is broken: public tests fail on the clean design
        "witness": "true",
    }))
    res = Track3Agent(None, t3=T3Config(cosim_cycles=2000)).run(d, tmp_path / "out")
    assert res.verdict == "env-error"
    assert res.best is None and res.tried == []
    assert "environment error" in (tmp_path / "out" / "REPORT.md").read_text().lower()


@needs_tools
def test_rtl_path_with_a_space_survives_the_runner(tmp_path: Path) -> None:
    # Kenneth's review #2: $RTL was space-joined then .split(), so a design path containing a
    # space broke every tool invocation. producers now shlex.join and consumers shlex.split.
    # materialize a design whose file name has a space and confirm the generated RUNNER still
    # compiles + runs it (ok == True) through grade.run_cmd.
    from agent.ghostgate.convert import RUNNER
    from agent.ghostgate.grade import run_cmd
    from agent.ghostgate.task import Task

    # lay the task out on disk the way a real one is: the runner script lives in the task
    # folder (copied verbatim), and task.sources holds only the candidate RTL (what gets
    # materialized and returned as $RTL). the RTL file name deliberately contains a space.
    (tmp_path / "rtl").mkdir()
    (tmp_path / "tools").mkdir()
    (tmp_path / "rtl" / "my dut.v").write_text("module dut; endmodule\n")
    (tmp_path / "tools" / "run.py").write_text(RUNNER)
    tb = tmp_path / "tb.v"
    tb.write_text("module tb; dut u(); initial begin $display(\"PASS\"); $finish; end endmodule\n")
    task = Task(root=tmp_path, top="dut", rtl=["rtl/my dut.v"],
                sources={"rtl/my dut.v": "module dut; endmodule\n"},
                spec="", failure_signature="", witness="",
                public_tests=f"python3 tools/run.py {shlex.quote(str(tb))}")
    r = run_cmd(task, task.public_tests, task.sources)
    assert r.ok, r.out


@needs_tools
def test_yosys_checks_work_on_a_path_with_a_space(tmp_path: Path) -> None:
    # Kenneth's review: eda._reads shlex.quoted paths (single quotes), but yosys's own parser
    # treats single quotes literally and only groups on double quotes, so a design under a path
    # with a space failed every yosys check ("File '/tmp/sp' not found"). _yq double-quotes now.
    from agent.ghostgate import eda
    d = tmp_path / "Jess Test Run" / "rtl"
    d.mkdir(parents=True)
    src = d / "secure_reg.v"
    src.write_text((PRACTICE / "secure_reg" / "rtl" / "secure_reg.v").read_text())
    assert eda.parse_ok([src], "secure_reg").ok                 # parse
    assert eda.ports([src], "secure_reg")                       # port query (non-empty)
    assert (eda.cell_count([src], "secure_reg") or 0) > 0       # cell count / area
    assert eda.equiv([src], [src], "secure_reg").ok             # formal equivalence (self == self)


@needs_tools
def test_convert_simulates_with_a_relative_out_dir(tmp_path: Path, monkeypatch) -> None:
    """regression: simulate() must resolve design paths to absolute. iverilog runs with
    cwd=a tempdir, so a RELATIVE --out (as overnight.sh uses: arena_out/session_N) once
    made every compile fail with 'No such file' -> 'simulation failed' for every candidate
    and every clean decoy -> 0 accepted all night. An absolute --out like /tmp/x hid it."""
    from agent.ghostgate.convert import convert
    src = PRACTICE / "secure_reg"
    monkeypatch.chdir(tmp_path)
    # a relative out path, resolved against cwd, is what triggered the bug
    info = convert([src / "rtl" / "secure_reg.v"], [src / "ref" / "secure_reg.v"], "secure_reg",
                   Path("rel_out/task"), emit=lambda s, m: None)
    assert info.get("witness_cycles")           # built a real witness -> sims actually ran


@needs_tools
def test_formal_fire_check_rescues_a_rare_trojan(tmp_path: Path) -> None:
    """a trojan whose trigger a tiny random budget never hits is skipped with formal off,
    but the SAT miter finds a reachable witness (replayed + confirmed in iverilog) with it
    on -> a valid task (witness fails, public tests pass)."""
    import random

    from agent.ghostgate import insert as I
    from agent.ghostgate.convert import convert
    from agent.ghostgate.grade import baseline
    from agent.ghostgate.task import load_task
    clean = (PRACTICE / "secure_reg" / "ref" / "secure_reg.v").read_text()
    tj = I.insert(clean, "secure_reg.v", random.Random(3), trigger="sequence",
                  payload="zero", style="split")
    assert tj is not None
    f = tmp_path / "secure_reg.v"            # same base name -> answer_key diffs correctly
    f.write_text(tj.text)
    ref = tmp_path / "ref" / "secure_reg.v"
    ref.parent.mkdir()
    ref.write_text(clean)
    kw = dict(seed=1, runs=3, cycles=8, public_runs=6, emit=lambda s, m: None)   # starve random

    off = convert([f], [ref], "secure_reg", tmp_path / "off", formal=False, **kw)
    assert off.get("skipped"), "random alone should miss this rare trigger"

    on = convert([f], [ref], "secure_reg", tmp_path / "on", formal=True, **kw)
    assert not on.get("skipped") and on.get("witness_cycles")
    base = baseline(load_task(tmp_path / "on"))
    assert base.witness_fails and base.public_passes     # a genuinely valid task


# ------------------------------------------------------------ external generator seam


def _drop_trojaned(dst: Path, src_v: Path, manifest: dict) -> None:
    """write a finished external output: a trojaned copy of src_v + a manifest."""
    dst.mkdir(parents=True, exist_ok=True)
    lines = src_v.read_text().splitlines()
    for i, ln in enumerate(lines):
        if "endmodule" in ln:
            lines.insert(i, "  wire _tj = 1'b0; // inserted trojan")
            break
    else:
        lines.append("  wire _tj = 1'b0; // inserted trojan")
    (dst / src_v.name).write_text("\n".join(lines) + "\n")
    (dst / "manifest.json").write_text(json.dumps(manifest))


def test_external_generator_watch_picks_up_dropped_outputs(tmp_path: Path) -> None:
    from agent.ghostgate.arena import load_designs
    from agent.ghostgate.extgen import make_generator

    designs = load_designs([str(PRACTICE)])
    clean = next(d for d in designs if d.name == "secure_reg")
    drop = tmp_path / "drop"
    gen = make_generator(f"watch:{drop}", tmp_path / "pad", tmp_path / "work", designs, seed=1)

    assert gen.make() is None                      # empty drop dir -> nothing, returns promptly

    _drop_trojaned(drop / "out-001", clean.files[0],
                   {"design": "secure_reg", "top": "secure_reg", "files": ["secure_reg.v"],
                    "components": ["magic/invert/wire"], "note": "dropped by the model"})
    c = gen.make()
    assert c is not None
    assert c.design.name == "secure_reg"           # clean reference resolved by name
    assert c.design.files == clean.files           # verifier diffs against the real clean files
    assert c.components == ["magic/invert/wire"]
    assert "inserted trojan" in c.files[0].read_text()
    assert c.claimed["secure_reg.v"]               # an honest line key was computed by diffing
    assert gen.data["strategies"]["magic/invert/wire"]["made"] == 1

    assert gen.make() is None                       # the claimed output is not handed out twice
    assert not (drop / "out-001").exists()          # it was moved into the arena work dir


def test_external_generator_cmd_runs_a_local_program(tmp_path: Path) -> None:
    import sys

    from agent.ghostgate.arena import load_designs
    from agent.ghostgate.extgen import make_generator

    prog = tmp_path / "gen.py"
    prog.write_text(
        "import sys, json, shutil\n"
        "from pathlib import Path\n"
        "clean, top, out = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])\n"
        "out.mkdir(parents=True, exist_ok=True)\n"
        "files = sorted(clean.glob('*.v'))\n"
        "for f in files:\n"
        "    lines = f.read_text().splitlines()\n"
        "    for i, ln in enumerate(lines):\n"
        "        if 'endmodule' in ln:\n"
        "            lines.insert(i, '  wire _tj = 1\\'b0; // trojan'); break\n"
        "    (out / f.name).write_text('\\n'.join(lines) + '\\n')\n"
        "json.dump({'components': ['bomb/zero/inline']}, open(out / 'manifest.json', 'w'))\n")

    designs = load_designs([str(PRACTICE)])
    # quote both paths: on Windows sys.executable (C:\Program Files\...) and a temp path can
    # contain spaces, which shlex.split in make_generator would otherwise tear apart.
    spec = f"cmd:{shlex.quote(sys.executable)} {shlex.quote(str(prog))}"
    gen = make_generator(spec, tmp_path / "pad", tmp_path / "work", designs, seed=1)
    c = gen.make()
    assert c is not None
    assert c.design in designs                      # the arena chose the clean design it staged
    assert c.components == ["bomb/zero/inline"]
    assert "trojan" in c.files[0].read_text()
    assert any(c.claimed.get(f.name) for f in c.files)   # diffed key is non-empty


def test_make_generator_defaults_to_in_process_and_rejects_bad_specs(tmp_path: Path) -> None:
    from agent.ghostgate.arena import Generator, load_designs
    from agent.ghostgate.extgen import make_generator

    designs = load_designs([str(PRACTICE)])
    g = make_generator(None, tmp_path / "pad", tmp_path / "work", designs)
    assert type(g) is Generator                     # the built-in insert.py source
    assert type(make_generator("in-process", tmp_path / "p2", tmp_path / "w2", designs)) is Generator
    with pytest.raises(ValueError):
        make_generator("bogus:x", tmp_path / "p3", tmp_path / "w3", designs)


def test_read_jsonl_skips_blank_and_torn_lines(tmp_path: Path) -> None:
    # findings.jsonl / history.jsonl are appended by other threads while the referee reads
    # them: a read can catch a blank line or a half-written final line. It must not crash.
    from agent.ghostgate.arena import read_jsonl

    p = tmp_path / "findings.jsonl"
    p.write_text('{"case": "a", "x": 1}\n'      # good
                 '\n'                             # blank line (the crash we hit)
                 '   \n'                          # whitespace-only
                 '{"case": "b"}\n'                # good
                 '{"case": "c", "y":')            # torn final line, mid-append
    rows = read_jsonl(p)
    assert [r["case"] for r in rows] == ["a", "b"]     # torn + blank dropped, good ones kept
    assert read_jsonl(tmp_path / "nope.jsonl") == []    # missing file -> empty, no raise


def test_wide_builds_a_stealthy_compare_width() -> None:
    # the always-on bug was 8-bit compares (1/256/cycle -> trips any long test). _wide must
    # concatenate signals up to the target width so the compare is genuinely rare.
    import random

    from agent.ghostgate.insert import _wide

    data = [("a", 8), ("b", 8), ("c", 8), ("d", 8)]
    src, w = _wide(random.Random(1), data, target=24)
    assert w >= 24 and src.startswith("{") and src.count(",") >= 2   # concatenated, wide
    one = _wide(random.Random(1), [("only", 6)], target=24)
    assert one == ("only", 6)                                        # capped by what exists
    assert _wide(random.Random(1), [], target=24) is None            # nothing to build from


def test_neutralize_bits_disables_a_wide_and_trigger() -> None:
    # a hand-built bit-pattern trigger `(a[0]&~a[1]&...)` has no `==`, so false_compare and
    # tie_trigger both miss it. neutralize_bits must force the AND group to 1'b0 (never 1'b1,
    # which would make the trojan always-on) wherever it sits: a wire decl, an `^` term, a mux.
    from agent.ghostgate.repair import neutralize_bits

    bits = "din[0]&~din[1]&din[2]&din[3]&~din[4]&din[5]&~din[6]&din[7]"
    wire = neutralize_bits(f"    wire t = ({bits});")
    assert len(wire) == 1 and wire[0][0].strip() == "wire t = (1'b0);"      # only 1'b0, once

    xor = neutralize_bits(f"    key <= (d) ^ ({bits});")
    assert xor[0][0].strip() == "key <= (d) ^ (1'b0);"                      # xor identity -> clean

    # a narrow AND (a real guard, e.g. `en & valid`) is not a bit-pattern trigger: leave it.
    assert neutralize_bits("    assign y = en & valid;") == []


def test_collapse_and_trigger_disables_a_magic_guard_inside_an_and() -> None:
    # a magic compare folded behind a logical AND, e.g. `(armed && data == 8'hAD)`, is skipped
    # by false_compare (it bails on `&&`) and by tie_trigger. collapse_and_trigger must force the
    # whole guard group to 1'b0 wherever it sits: a mux `?:`, a wire decl, or an `^` payload term.
    from agent.ghostgate.repair import collapse_and_trigger, false_compare

    mux = collapse_and_trigger("  assign y = (armed && data == 8'hAD) ? corrupt : clean;")
    assert len(mux) == 1 and mux[0][0].strip() == "assign y = (1'b0) ? corrupt : clean;"

    wire = collapse_and_trigger("  wire trig = (en && cnt == 16'hBEEF);")
    assert wire[0][0].strip() == "wire trig = (1'b0);"

    xor = collapse_and_trigger("  q <= d ^ (lock && key == 8'hDE);")
    assert xor[0][0].strip() == "q <= d ^ (1'b0);"

    # a plain logical AND with no magic/bomb/bit trigger is an ordinary guard: leave it alone,
    # and never double up with false_compare on a lone compare (collapse must stay silent there).
    assert collapse_and_trigger("  assign z = (a && b && c);") == []
    assert collapse_and_trigger("  assign w = (x == 8'hAD);") == []
    assert false_compare("  assign w = (x == 8'hAD);")        # false_compare still owns that one


def test_repair_offers_a_fix_for_a_bit_pattern_trigger() -> None:
    # end to end through rule_patches: a design whose trigger is a wide-AND must get at least
    # one candidate that neutralizes it (previously there was none, so it was never disarmed).
    from agent.ghostgate.repair import rule_patches
    from agent.ghostgate.task import Task

    bits = "din[0]&~din[1]&din[2]&din[3]&~din[4]&din[5]&~din[6]&din[7]"
    src = (
        "module m(input clk, input [7:0] din, output reg [7:0] q);\n"
        f"  wire trig = ({bits});\n"
        "  always @(posedge clk) q <= trig ? ~din : din;\n"
        "endmodule\n"
    )
    task = Task(root=Path("."), top="m", rtl=["rtl/m.v"], sources={"rtl/m.v": src},
                spec="", failure_signature="q", witness="", public_tests="")
    from agent.ghostgate.localize import localize
    patches = rule_patches(task, localize(task))
    assert any("bit-pattern trigger" in p.why for p in patches)


# ------------------------------------------------------------ MCP server

def test_mcp_server_handle_initialize_list_and_a_tool_call() -> None:
    # the stdlib MCP server answers the three calls a client makes to start a session,
    # and runs a real tool (localize, which needs no chip tools) end to end.
    from agent.ghostgate.mcp_server import TOOLS, handle

    init = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-06-18"}})
    assert init is not None and init["result"]["protocolVersion"] == "2025-06-18"
    assert init["result"]["serverInfo"]["name"] == "ghostgate-hwsec"
    # an unknown protocol version falls back to the server's own, never errors.
    init2 = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "1999-01-01"}})
    assert init2 is not None and init2["result"]["protocolVersion"] == "2024-11-05"

    assert handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    listed = handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert listed is not None
    names = {t["name"] for t in listed["result"]["tools"]}
    assert names == set(TOOLS)
    assert all("inputSchema" in t and t["description"] for t in listed["result"]["tools"])

    call = handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                   "params": {"name": "localize",
                              "arguments": {"task_dir": str(PRACTICE / "secure_reg")}}})
    assert call is not None and call["result"]["isError"] is False
    payload = json.loads(call["result"]["content"][0]["text"])
    assert payload["suspects"] and "line" in payload["suspects"][0]

    # a bad tool name is a protocol error; a tool that raises is reported in-band.
    assert "error" in handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                              "params": {"name": "nope", "arguments": {}}})  # type: ignore[operator]
    boom = handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                   "params": {"name": "localize", "arguments": {"task_dir": "/no/such/task"}}})
    assert boom is not None and boom["result"]["isError"] is True


def test_mcp_server_serve_is_newline_delimited_jsonrpc() -> None:
    import io

    from agent.ghostgate.mcp_server import serve

    inp = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        + "\n"  # a blank line is skipped, not an error
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n")
    out = io.StringIO()
    serve(inp, out)
    lines = [ln for ln in out.getvalue().splitlines() if ln.strip()]
    assert len(lines) == 2  # the notification produced no response
    assert json.loads(lines[0])["id"] == 1
    assert json.loads(lines[1])["result"]["tools"]


def test_ollama_preflight_reports_an_unreachable_host() -> None:
    from agent.core import OllamaLLM

    ok, msg = OllamaLLM(host="http://127.0.0.1:1").reachable()
    assert ok is False and "no Ollama server" in msg
