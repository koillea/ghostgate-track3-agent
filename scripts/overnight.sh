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
git config user.name  >/dev/null 2>&1 || git config user.name  "ghostgate-arena"
git config user.email >/dev/null 2>&1 || git config user.email "actions@users.noreply.github.com"

# bounded so a network hang (locked sandbox, auth prompt) can't silently eat a session.
echo "staging clean cores..."; timeout 180 bash scripts/fetch_cores.sh || echo "(core fetch failed/timed out; using practice cores only)"
DESIGNS=(practice/track3)
[ -f arena_designs/fir/fir_audio_top.v ] && DESIGNS+=("arena_designs/fir/fir_audio_top.v:fir_audio_top")
AES="$(ls arena_designs/aes/*.v 2>/dev/null | paste -sd,)"
[ -n "$AES" ] && DESIGNS+=("$AES:aes")

# SMOKE GATE: prove the env can actually accept a trojan on the small practice cores
# before committing the whole night. If this accepts 0, something is broken (toolchain,
# env, disk) and a long run would just spin producing nothing — so abort loudly now.
echo "=== smoke check (practice cores, ~90s) ==="
mkdir -p arena_out
rm -rf arena_out/smoke
python3 -u -m agent.ghostgate arena --offline --minutes 1 --seed 99 \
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
  remain_min=$(( (END - $(date +%s)) / 60 ))
  [ "$remain_min" -lt 10 ] && break
  session=$((session + 1))
  mins=$(( remain_min < SESSION_MIN ? remain_min : SESSION_MIN ))
  echo "=== session $session: ${mins} min offline  ($(date -u +%H:%MZ)) ==="
  # -u = unbuffered, tee to a per-session log you can tail live; no grep pipe to swallow output.
  python3 -u -m agent.ghostgate arena --offline --minutes "$mins" --seed "$session" \
    --designs "${DESIGNS[@]}" --out "arena_out/session_$session" 2>&1 \
    | tee "arena_out/session_$session.log" || echo "(session $session ended with an error)"
  acc=$(grep -c "accepted ->" "arena_out/session_$session/timeline.log" 2>/dev/null); acc=${acc:-0}
  fails=$(grep -c "simulation failed" "arena_out/session_$session/timeline.log" 2>/dev/null); fails=${fails:-0}
  echo "--- session $session result: $acc accepted, $fails sim-failures ---"
  git add scratchpad/arena
  git commit -m "overnight arena session $session [skip ci]

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01UyGDPKFDKqqEpB6JXK2obv" || echo "(nothing new to commit)"
  git pull --rebase --autostash origin scratchpad 2>/dev/null || true
  git push origin scratchpad || echo "PUSH FAILED — results are committed locally; push in the morning: git push origin scratchpad"
  now=$(date +%s); [ "$now" -ge "$END" ] && break
  rest=$(( (END - now) / 60 )); rest=$(( rest < REST_MIN ? rest : REST_MIN ))
  [ "$rest" -gt 1 ] && { echo "=== resting ${rest} min ==="; sleep $((rest * 60)); }
done
echo "=== overnight run complete: $session session(s). See arena_out/session_*/ARENA.md and scratchpad/arena/runs/ ==="
