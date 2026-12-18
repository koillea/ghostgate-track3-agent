#!/usr/bin/env bash
# Unattended overnight training: run the arena offline in ~4h sessions with rests between,
# accumulating into the shared scratchpad and pushing results after each session.
# OFFLINE = zero model credits; it only uses CPU (yosys + iverilog). Run it inside a
# container that has the OSS CAD Suite (e.g. Kenneth's hwsec image) from the repo root.
#
#   TOTAL_HOURS=11 SESSION_MIN=240 REST_MIN=90 bash scripts/overnight.sh
#
# Tunables (env): TOTAL_HOURS total wall-clock budget, SESSION_MIN per-session minutes,
# REST_MIN rest between sessions. Defaults give ~4h on / ~1.5h rest over ~11h.
# OFFLINE=0 runs online against a local Ollama (OLLAMA_HOST, default localhost:11434;
# inside the container use http://host.docker.internal:11434) instead of the default
# offline rule-based repairer. Example:
#   OFFLINE=0 OLLAMA_HOST=http://host.docker.internal:11434 bash scripts/overnight.sh
set -uo pipefail
cd "$(dirname "$0")/.."
# use the oss-cad-suite toolchain if present: its iverilog/vvp match what this agent was
# validated against. a stray system iverilog (e.g. a broken /usr/bin/iverilog 12) makes
# every simulation fail, so put the suite first on PATH. override with OSS_CAD_BIN=/path.
for d in "${OSS_CAD_BIN:-}" /opt/oss-cad-suite/bin "$HOME/tools/oss-cad-suite/bin" /opt/oss-cad-suite-*/bin; do
  if [ -n "$d" ] && [ -x "$d/iverilog" ] && [ -x "$d/yosys" ]; then export PATH="$d:$PATH"; break; fi
done
command -v yosys    >/dev/null || { echo "ERROR: yosys not on PATH (run inside the hwsec toolchain)"; exit 1; }
command -v iverilog >/dev/null || { echo "ERROR: iverilog not on PATH"; exit 1; }
echo "toolchain: $(command -v iverilog)  |  $(command -v yosys)"
# sanity: the chosen iverilog must actually compile and run, or every sim will fail
printf 'module _c; initial $display("OK"); endmodule
' > /tmp/_cadcheck.v
if ! (iverilog -g2012 -o /tmp/_cadcheck.vvp /tmp/_cadcheck.v && vvp -n /tmp/_cadcheck.vvp | grep -q OK); then
  echo "ERROR: $(command -v iverilog) cannot compile+run a trivial module. Set OSS_CAD_BIN to a good oss-cad-suite bin dir."; exit 1
fi

TOTAL_HOURS=${TOTAL_HOURS:-11}
SESSION_MIN=${SESSION_MIN:-240}
REST_MIN=${REST_MIN:-90}
END=$(( $(date +%s) + TOTAL_HOURS * 3600 ))

# OFFLINE=1 (default): rule-based repairer, zero model credits, CPU only. OFFLINE=0: online,
# using a local Ollama (keyless, still zero Claude credits) at OLLAMA_HOST — slower (a model
# call per patch round) and it adds LLM-written patch candidates on top of the rule patches.
# Inside Kenneth's container, Ollama on the Mac host is http://host.docker.internal:11434.
# Online defaults are lean (qwen3:4b, num_ctx 4096, 1 LLM round) to keep RAM down; override
# with MODEL=, NUM_CTX=, LLM_ROUNDS= for a stronger machine.
OFFLINE=${OFFLINE:-1}
OLLAMA_HOST=${OLLAMA_HOST:-http://localhost:11434}
# Online defaults are deliberately LEAN to keep RAM down on a laptop: the small 4B model,
# a 4096-token context (the big RAM lever after the model), and one LLM round per case.
# Override any of them for a beefier machine, e.g. MODEL=qwen3:8b NUM_CTX=16384 LLM_ROUNDS=2.
MODEL=${MODEL:-qwen3:4b}
NUM_CTX=${NUM_CTX:-4096}
LLM_ROUNDS=${LLM_ROUNDS:-1}
# Milestone pushes are OFF by default in the CLI now (opt-in), but an unattended overnight run
# is exactly when you want them (so you can watch progress live on the branch). Opt in here;
# set PROGRESS_BRANCH="" to disable, or to another branch name to redirect.
PROGRESS_BRANCH=${PROGRESS_BRANCH:-arena-progress}
if [ "$OFFLINE" = 1 ]; then
  MODE_ARGS=(--offline); MODE_DESC="offline"
else
  MODE_ARGS=(--ollama-host "$OLLAMA_HOST" --model "$MODEL" --num-ctx "$NUM_CTX" --llm-rounds "$LLM_ROUNDS")
  MODE_DESC="online (ollama @ $OLLAMA_HOST, $MODEL, num_ctx $NUM_CTX, ${LLM_ROUNDS} round(s))"
fi
echo "repairer mode: $MODE_DESC"

# Thermal / manual kill switch. scripts/thermal-guard.sh runs on the Mac (outside the
# container) and drops STOP_FILE if the laptop overheats; you can also `touch` it by hand.
# When it appears we SIGTERM the running arena (it finishes in-flight work, writes its
# report, commits and pushes) and don't start another session. The bind mount in Kenneth's
# hwsec image is ./workspace <-> /workspace, so /workspace/.thermal-stop is visible to both.
STOP_FILE=${STOP_FILE:-/workspace/.thermal-stop}
WATCH_INTERVAL=${WATCH_INTERVAL:-20}
# Clear a stale stop file from a previous run so we don't abort immediately.
[ -e "$STOP_FILE" ] && { echo "note: clearing stale stop file $STOP_FILE"; rm -f "$STOP_FILE" 2>/dev/null || true; }
echo "kill switch: watching $STOP_FILE every ${WATCH_INTERVAL}s (thermal-guard.sh on the Mac drops it; or touch it to stop)"
git config user.name  >/dev/null 2>&1 || git config user.name  "ghostgate-arena"
git config user.email >/dev/null 2>&1 || git config user.email "actions@users.noreply.github.com"

# Robust results push. The earlier failure mode (run 4): an outside push made our push
# non-fast-forward; the end-of-session `git pull --rebase` then conflicted, the script did
# NOT check its exit code and carried on MID-REBASE, so later sessions committed on a
# detached HEAD and never reached GitHub. push_results checks every step: it rebases our
# commits onto the remote tip, ABORTS a conflicted rebase (keeping our commits on the
# branch, never mid-rebase), logs loudly, retries a non-ff push, and reattaches if a prior
# bug left us detached. Set PUSH_BRANCH=arena/run<N> to isolate a run and sidestep races.
PUSH_BRANCH=${PUSH_BRANCH:-scratchpad}
push_results() {
  if ! git symbolic-ref -q HEAD >/dev/null; then
    echo "!!! WARNING: detached HEAD — reattaching to $PUSH_BRANCH before pushing"
    git checkout -B "$PUSH_BRANCH" || { echo "!!! could not reattach to $PUSH_BRANCH"; return 1; }
  fi
  local tries
  for tries in 1 2 3 4 5; do
    if git ls-remote --exit-code origin "$PUSH_BRANCH" >/dev/null 2>&1; then
      git fetch -q origin "$PUSH_BRANCH" || { echo "!!! push attempt $tries: fetch failed; retrying"; sleep 5; continue; }
      if ! git rebase --autostash FETCH_HEAD; then
        git rebase --abort 2>/dev/null || true
        echo "!!! PUSH REJECTED (attempt $tries): rebase onto origin/$PUSH_BRANCH conflicted."
        echo "    Aborted the rebase; local commits are safe on $PUSH_BRANCH (NOT detached). Will retry next session."
        return 1
      fi
    fi
    if git push origin "HEAD:$PUSH_BRANCH"; then
      echo "pushed $PUSH_BRANCH (attempt $tries)"
      return 0
    fi
    echo "!!! PUSH REJECTED (attempt $tries): non-fast-forward on $PUSH_BRANCH — refetching and rebasing."
    sleep 5
  done
  echo "PUSH FAILED after 5 attempts — results are committed locally on $PUSH_BRANCH; push by hand: git push origin $PUSH_BRANCH"
  return 1
}

# bounded so a network hang (locked sandbox, auth prompt) can't silently eat a session.
# macOS ships no `timeout`; use it if present, else gtimeout (coreutils via brew), else run
# unbounded ($TIMEOUT empty). ${TIMEOUT:+$TIMEOUT 180} expands to nothing when none is found.
if command -v timeout >/dev/null 2>&1; then TIMEOUT=timeout
elif command -v gtimeout >/dev/null 2>&1; then TIMEOUT=gtimeout
else TIMEOUT=""; echo "(no timeout/gtimeout found — fetching cores unbounded)"; fi
echo "staging clean cores..."; ${TIMEOUT:+$TIMEOUT 180} bash scripts/fetch_cores.sh || echo "(core fetch failed/timed out; using practice cores only)"
DESIGNS=(practice/track3)
# FIR is disabled by default: the generator can't yet make valid trojans on it (its bits
# trigger indexes FIR's tap arrays / shift registers with signed part-selects -> uncompilable
# RTL, all rejected by the verifier), and the repairer mislabels FIR's own saturation clamp
# as a trigger. Left in, FIR was ~80% of accepted cases and all unsolved, dragging the whole
# disarm rate to ~0. Re-enable with INCLUDE_FIR=1 once the generator produces compilable FIR
# trojans. AES stays on (it works: solved every time in the memory).
if [ "${INCLUDE_FIR:-0}" = 1 ] && [ -f arena_designs/fir/fir_audio_top.v ]; then
  DESIGNS+=("arena_designs/fir/fir_audio_top.v:fir_audio_top")
fi
# `paste -sd, -`: the trailing `-` (read stdin) is required by BSD/macOS paste; GNU paste
# accepts it too. Without it, macOS paste prints a usage error and the AES list comes up empty.
AES="$(ls arena_designs/aes/*.v 2>/dev/null | paste -sd, -)"
[ -n "$AES" ] && DESIGNS+=("$AES:aes")

# SMOKE GATE: prove the env can actually accept a trojan on the small practice cores
# before committing the whole night. If this accepts 0, something is broken (toolchain,
# env, disk) and a long run would just spin producing nothing — so abort loudly now.
echo "=== smoke check (practice cores, ~90s) ==="
mkdir -p arena_out
rm -rf arena_out/smoke
python3 -u -m agent.ghostgate arena "${MODE_ARGS[@]}" --minutes 1 --seed 99 \
  --designs practice/track3 --out arena_out/smoke >arena_out/smoke.log 2>&1 || true
# grep -c prints "0" AND exits 1 on no match, so `|| echo 0` would double it to "0\n0"
# (then `[ -lt ]` dies with "integer expression expected"). Capture stdout, default if empty.
SMOKE_OK=$(grep -c "accepted ->" arena_out/smoke/timeline.log 2>/dev/null); SMOKE_OK=${SMOKE_OK:-0}
echo "smoke: $SMOKE_OK trojan(s) accepted (see arena_out/smoke.log / smoke/timeline.log)"
if [ "$SMOKE_OK" -lt 1 ]; then
  echo "ERROR: smoke check accepted 0 trojans — the environment is not producing valid sims."
  echo "       NOT starting the overnight run. Last 15 lines of the smoke log:"
  tail -15 arena_out/smoke.log 2>/dev/null
  exit 1
fi

session=0
while [ "$(date +%s)" -lt "$END" ]; do
  if [ -e "$STOP_FILE" ]; then echo "=== kill switch ($STOP_FILE) set — ending the run before a new session ==="; break; fi
  remain_min=$(( (END - $(date +%s)) / 60 ))
  [ "$remain_min" -lt 10 ] && break
  session=$((session + 1))
  mins=$(( remain_min < SESSION_MIN ? remain_min : SESSION_MIN ))
  echo "=== session $session: ${mins} min ${MODE_DESC}  ($(date -u +%H:%MZ)) ==="
  # Run the arena in the background so we hold its real PID (a `| tee` pipeline would give
  # us tee's PID instead); > >(tee ...) still streams live AND writes the per-session log.
  # -u = unbuffered so the live tail isn't delayed.
  python3 -u -m agent.ghostgate arena "${MODE_ARGS[@]}" --minutes "$mins" --seed "$session" \
    --designs "${DESIGNS[@]}" --out "arena_out/session_$session" \
    --progress-branch "$PROGRESS_BRANCH" \
    > >(tee "arena_out/session_$session.log") 2>&1 &
  apid=$!
  # Kill-switch watcher: if STOP_FILE appears while the arena runs, SIGTERM it ONCE. The
  # arena traps SIGTERM, finishes in-flight work, writes its report, and exits cleanly so
  # the commit+push below still happens.
  ( while kill -0 "$apid" 2>/dev/null; do
      if [ -e "$STOP_FILE" ]; then
        echo "=== kill switch ($STOP_FILE) set — stopping the arena cleanly (SIGTERM) ==="
        kill -TERM "$apid" 2>/dev/null
        break
      fi
      sleep "$WATCH_INTERVAL"
    done ) &
  wpid=$!
  wait "$apid" || echo "(session $session ended with an error)"
  kill "$wpid" 2>/dev/null || true; wait "$wpid" 2>/dev/null || true
  acc=$(grep -c "accepted ->" "arena_out/session_$session/timeline.log" 2>/dev/null); acc=${acc:-0}
  fails=$(grep -c "simulation failed" "arena_out/session_$session/timeline.log" 2>/dev/null); fails=${fails:-0}
  echo "--- session $session result: $acc accepted, $fails sim-failures ---"
  git add scratchpad/arena
  git commit -m "overnight arena session $session [skip ci]

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01UyGDPKFDKqqEpB6JXK2obv" || echo "(nothing new to commit)"
  push_results || true   # checked rebase + retry loop; never continues mid-rebase (see push_results above)
  if [ -e "$STOP_FILE" ]; then echo "=== kill switch ($STOP_FILE) set — results pushed, not starting another session ==="; break; fi
  now=$(date +%s); [ "$now" -ge "$END" ] && break
  rest=$(( (END - now) / 60 )); rest=$(( rest < REST_MIN ? rest : REST_MIN ))
  [ "$rest" -gt 1 ] && { echo "=== resting ${rest} min ==="; sleep $((rest * 60)); }
done
echo "=== overnight run complete: $session session(s). See arena_out/session_*/ARENA.md and scratchpad/arena/runs/ ==="
