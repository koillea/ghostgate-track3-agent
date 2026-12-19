# Novel-style trojans (Claude-authored)

A small, diverse trojan set written to stress the repairer on shapes the template
generator (`insert.py`) does **not** make — so we can see where the offline agent reasons
and where it still pattern-matches. Each case is a `<name>/{ref,rtl}/<file>.v` pair: `ref`
is the clean design, `rtl` is the trojaned one. `convert.py` builds the witnessed task from
the diff; run the whole set with the scratchpad OFF:

    PATH=$HOME/tools/oss-cad-suite/bin:$PATH PYTHONPATH=. python3 scripts/run_novel.py

| case | style | gated-sink family? | result (scratchpad off) |
|---|---|---|---|
| `twin_arith` | multi-sink: one counter trigger corrupts two writes (din+K and a cross-register freeze) | partly | valid fix, score 98.75 (lost minimality: 2-line patch vs. 1 tie-off) |
| `or_enable` | a control enable forced high by OR-ing a magic backdoor into the expression | no | disarmed, score 100 — caught by the magic-compare localizer, not the restore-sink rule |
| `fsm_backdoor` | a backdoor next-state transition (IDLE→OPEN on a magic code), pure control flow | no | disarmed, score 100 — localize flags the backdoor compare; repair drops it |

Takeaway: the agent's coverage is broader than the restore-sink rule alone, because
`localize.py`'s magic/comparator heuristics feed generic neutralize repairs. The restore-sink
rule's one visible gap here is `twin_arith`'s second sink (`b <= trg ? a : din2`), which reads
as a two-signal mux and is skipped to avoid false-flagging legitimate muxes — the agent still
disarms it via the other path, just not at perfect minimality.

These are first-party designs (safe to commit). Real third-party trojans (Trust-Hub, and the
organizers' practice modules) are kept out of this repo for licensing — build them with
`scripts/build_trusthub.py` from the raw downloads.
