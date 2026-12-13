#!/usr/bin/env bash
# thermal-guard.sh — HOST-SIDE thermal watchdog for the overnight arena run.
#
# Run this on the Mac itself (NOT inside the container), in its own terminal, alongside
# `scripts/overnight.sh`. It polls CPU temperature and, if the laptop stays too hot, drops
# a stop file that the in-container overnight.sh watches. The arena then shuts down
# cleanly (finishes in-flight work, writes its report, commits, pushes) instead of cooking
# the MacBook. It never force-kills anything.
#
#   bash scripts/thermal-guard.sh                        # defaults: trip at >=95C sustained
#   TEMP_MAX_C=90 INTERVAL=20 HOLD=4 bash scripts/thermal-guard.sh
#   TEMP_CMD='my-temp-tool --value' bash scripts/thermal-guard.sh   # any cmd printing degrees C
#
# Why 95C sustained by default: MacBooks run 85-95C normally under a pegged CPU and only
# throttle near ~100C, so a lower cutoff would trip constantly and abort the night. HOLD
# requires the temperature to STAY over the limit for several reads, ignoring brief spikes.
#
# STOP_FILE must be the HOST path that maps to the container's stop file. Kenneth's hwsec
# compose bind-mounts ./workspace <-> /workspace, so the default host path here
# (./workspace/.thermal-stop) lands at /workspace/.thermal-stop in the container, which is
# overnight.sh's default STOP_FILE. If your mount differs, set STOP_FILE on BOTH sides.
set -uo pipefail

TEMP_MAX_C=${TEMP_MAX_C:-95}      # trip threshold, degrees C
INTERVAL=${INTERVAL:-30}          # seconds between reads
HOLD=${HOLD:-3}                   # consecutive over-limit reads required to trip
STOP_FILE=${STOP_FILE:-./workspace/.thermal-stop}
ARCH=$(uname -m)

# Print CPU temperature in degrees C (a bare number) on stdout, or nothing on failure.
read_temp() {
  if [ -n "${TEMP_CMD:-}" ]; then eval "$TEMP_CMD" | grep -oE '[0-9]+(\.[0-9]+)?' | head -1; return; fi
  if command -v osx-cpu-temp >/dev/null 2>&1; then
    osx-cpu-temp 2>/dev/null | grep -oE '[0-9]+(\.[0-9]+)?' | head -1; return; fi
  if command -v istats >/dev/null 2>&1; then
    istats cpu temp --value-only 2>/dev/null | grep -oE '[0-9]+(\.[0-9]+)?' | head -1; return; fi
  if command -v powermetrics >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    sudo -n powermetrics --samplers smc -i1 -n1 2>/dev/null \
      | grep -iE 'CPU die temperature' | grep -oE '[0-9]+(\.[0-9]+)?' | head -1; return; fi
  return 1
}

is_num() { [[ "$1" =~ ^[0-9]+(\.[0-9]+)?$ ]]; }

# Preflight: if we cannot read a temperature we must NOT pretend to guard — bail loudly
# with exact, arch-specific setup steps.
probe=$(read_temp 2>/dev/null || true)
if ! is_num "$probe"; then
  echo "thermal-guard: could not read CPU temperature on this Mac (arch: $ARCH)." >&2
  if [ "$ARCH" = "arm64" ]; then
    echo "  Apple Silicon: the dependable source is powermetrics, which needs root. Either:" >&2
    echo "    • allow it without a password — run 'sudo visudo' and add this line:" >&2
    echo "        $(whoami) ALL=(root) NOPASSWD: /usr/bin/powermetrics" >&2
    echo "      then re-run this script (it auto-uses sudo powermetrics), OR" >&2
    echo "    • install a sensor tool and point TEMP_CMD at it, e.g.  brew install macmon" >&2
    echo "        then  TEMP_CMD='sudo macmon pipe -s1 | head -1' bash scripts/thermal-guard.sh" >&2
  else
    echo "  Intel: install a no-sudo reader:" >&2
    echo "        brew install osx-cpu-temp        (then just re-run this script), or" >&2
    echo "        gem install iStats" >&2
  fi
  echo "  Or set TEMP_CMD to any command that prints the temperature in C." >&2
  exit 1
fi

echo "thermal-guard: arch $ARCH, current ${probe}C. Trip at >=${TEMP_MAX_C}C held for ${HOLD} reads (${INTERVAL}s apart)."
echo "thermal-guard: stop file is $STOP_FILE  (must map to overnight.sh's STOP_FILE in the container)."
mkdir -p "$(dirname "$STOP_FILE")" 2>/dev/null || true
# Clear a stale stop file so a previous trip doesn't look current.
[ -f "$STOP_FILE" ] && { echo "thermal-guard: clearing stale stop file."; rm -f "$STOP_FILE"; }

over=0
while true; do
  t=$(read_temp 2>/dev/null || true)
  if is_num "$t"; then
    ti=${t%.*}                                   # integer part for a portable compare
    if [ "$ti" -ge "$TEMP_MAX_C" ]; then
      over=$((over + 1))
      echo "$(date +%H:%M:%S)  ${t}C  HOT ($over/$HOLD)"
    else
      [ "$over" -gt 0 ] && echo "$(date +%H:%M:%S)  ${t}C  cooled — counter reset"
      over=0
    fi
    if [ "$over" -ge "$HOLD" ]; then
      echo "=== THERMAL CUTOFF: ${t}C >= ${TEMP_MAX_C}C sustained. Signalling the arena to stop. ==="
      if ! date > "$STOP_FILE" 2>/dev/null; then
        echo "ERROR: could not write $STOP_FILE — check the path maps into the container." >&2
        exit 2
      fi
      echo "Stop file written. The arena will finish in-flight work and shut down cleanly; the guard is done."
      exit 0
    fi
  else
    echo "$(date +%H:%M:%S)  (temperature read failed — skipping this tick)"
  fi
  sleep "$INTERVAL"
done
