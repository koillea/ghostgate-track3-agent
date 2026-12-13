# Thermal / kill switch for overnight runs

An 8-hour arena run pegs the CPU. `scripts/thermal-guard.sh` watches the MacBook's
temperature and stops the run cleanly if it stays too hot, so an unattended run can't cook
the laptop. It's also a plain kill switch: you can stop a run by hand the same way.

## How it works

The arena runs **inside** the container, which can't read the Mac's hardware sensors — so
this is split in two:

- **`scripts/thermal-guard.sh`** runs on the **Mac** (outside Docker). It polls CPU
  temperature and, when the Mac stays over the limit, drops a **stop file**.
- **`scripts/overnight.sh`** (inside the container) watches that stop file. When it
  appears, it sends the running arena a `SIGTERM`. The arena traps it, finishes the
  in-flight repair, writes its report, commits and pushes — then the loop ends without
  starting another session. Nothing is force-killed.

The two sides meet at the bind mount. Kenneth's `hwsec` image maps `./workspace` (host) to
`/workspace` (container), so the defaults line up:
- guard default `STOP_FILE=./workspace/.thermal-stop` (host path)
- overnight default `STOP_FILE=/workspace/.thermal-stop` (container path)

If your mount is different, set `STOP_FILE` on **both** sides to paths that point at the
same file.

## Running it (two terminals)

Terminal 1 — the run, inside the container (as today):

```
export PATH=/opt/oss-cad-suite/bin:$PATH
SESSION_MIN=60 REST_MIN=15 TOTAL_HOURS=8 bash scripts/overnight.sh
```

Terminal 2 — the guard, on the Mac (not in the container), from the repo on the host:

```
bash scripts/thermal-guard.sh
```

Tunables (env vars on the guard): `TEMP_MAX_C` (default 95), `INTERVAL` seconds
(default 30), `HOLD` consecutive over-limit reads to trip (default 3). Why 95°C sustained:
MacBooks sit at 85–95°C under a pegged CPU normally and only throttle near ~100°C, so a
lower cutoff would trip constantly. Lower `TEMP_MAX_C` if you want more headroom.

## Reading the temperature

The guard auto-detects a reader:

- **Intel Mac** — `brew install osx-cpu-temp` (no sudo). Or `gem install iStats`.
- **Apple Silicon** — the dependable source is `powermetrics`, which needs root. Either
  allow it without a password (`sudo visudo`, add
  `<you> ALL=(root) NOPASSWD: /usr/bin/powermetrics`) and re-run, or install a sensor tool
  and point `TEMP_CMD` at it, e.g. `brew install macmon` then
  `TEMP_CMD='sudo macmon pipe -s1 | head -1' bash scripts/thermal-guard.sh`.
- **Anything** — `TEMP_CMD='<cmd>'` where the command prints the temperature in °C; the
  guard pulls the first number out of its output.

If it can't read a temperature it refuses to start (it won't pretend to guard) and prints
the exact setup step for your Mac.

## Stopping a run by hand

From inside the container: `touch /workspace/.thermal-stop` (or whatever `STOP_FILE` is).
The current session stops cleanly, pushes, and the run ends. Remove the file before the
next run (the guard and overnight.sh both clear a stale one on startup).
