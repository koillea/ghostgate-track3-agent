# Plugging an external trojan generator into the arena

The arena's generator is the one agent that is easy to swap. By default it builds
trojans in-process with `insert.py`. The `--generator` flag lets a **separate local
program** be the source instead — for example a self-testing deep-learning trojan
generator — without touching the verifier, repairer, referee, stats, variety rules,
or milestone pushes. Everything stays offline: the arena never calls a hosted model,
so credit spend is unchanged. Your model runs as its own process on the same box.

```
--generator in-process        # default: the built-in insert.py generator
--generator cmd:<command>     # run your program once per output
--generator watch:<dir>       # pick up outputs your program drops in a directory
```

## What the external program must produce

Either mode produces the same thing the built-in generator does — a trojaned copy of
a clean design, plus an honest line-level answer key — written to an **output
directory**:

```
<out>/
  manifest.json
  aes.v            # the trojaned RTL, same file names as the clean design
  ...
```

`manifest.json`:

```json
{
  "design": "aes",
  "top": "aes",
  "files": ["aes.v"],
  "claimed": {"aes.v": [12, 13]},
  "components": ["magic/invert/wire"],
  "note": "wide AND of 4 key bits flips the MSB"
}
```

| field        | required | meaning |
|--------------|----------|---------|
| `design`     | watch mode | name of the clean design this is built from (must match an arena design, unless you ship a `clean/` dir — see below) |
| `top`        | no | top module; defaults to the matched design's top |
| `files`      | no | which files are the output; defaults to every `*.v` in the dir |
| `claimed`    | no | file → trojan line numbers (your own answer key). **If omitted it is computed by diffing each trojaned file against the clean reference**, so a key always exists |
| `components` | no | strategy labels, e.g. `"magic/invert/wire"`; drives the per-strategy stats, retirement, and variety signatures in the report. Use real `trigger/payload/style` labels if you want those stats to mean something; defaults to `["external"]` |
| `note`       | no | human description shown in the timeline |

### The clean reference

The verifier and referee grade by diffing the trojaned RTL against a **clean
reference** (they never trust your `claimed` as ground truth — they recompute it).
The reference is resolved as:

1. the arena design whose name equals `manifest["design"]`; or
2. a `clean/` subdirectory inside the output dir holding the clean RTL, if the name
   matches no arena design.

In `cmd:` mode you don't need to worry about this — the arena hands your program the
clean design and uses it as the reference automatically. In `watch:` mode, name a
design the arena was started with, or ship a `clean/` dir.

## `cmd:` mode

Per output the arena stages a clean design to a temp dir and runs:

```
<command> <clean_dir> <top> <out_dir>
```

Your program reads the clean RTL from `<clean_dir>`, writes the trojaned RTL (and an
optional `manifest.json`) into `<out_dir>`, and exits 0. A non-zero exit or a timeout
(default 600 s) is logged and skipped — it never stops the loop.

```
python -m agent.ghostgate arena practice/track3 \
  --generator "cmd:python /path/to/my_model.py" --minutes 60
```

Your program is invoked as `python /path/to/my_model.py <clean_dir> <top> <out_dir>`.

## `watch:` mode (best for a long-running model)

Your model runs independently — its own process, its own GPU, its own pace — and
**drops finished outputs** into a directory, one subdirectory each. The arena claims
them (by atomic rename) as they appear, so write the RTL first and the
`manifest.json` **last**: a subdirectory is only picked up once it contains a
`manifest.json`. This is the loosest coupling and keeps your model fully decoupled
from the arena's lifecycle.

```
python -m agent.ghostgate arena practice/track3 \
  --generator "watch:/home/dev/trojan_drop" --minutes 60
```

Your model, separately:

```
# produce one output
mkdir -p /home/dev/trojan_drop/out-0001
cp my_trojaned_aes.v /home/dev/trojan_drop/out-0001/aes.v
# write the manifest LAST so the arena doesn't grab a half-written dir
echo '{"design":"aes","components":["magic/invert/wire"]}' \
  > /home/dev/trojan_drop/out-0001/manifest.json
```

When the drop dir is empty the arena waits briefly and loops, so you can start it
before your model has produced anything.

## How much of the arena you keep

Everything except trojan creation. The output still flows generator → verifier →
repairer → referee; the verifier recomputes the honest key and rejects fakes/decoys;
the repairer stays blind; the referee re-checks with a fresh seed; the report still
tracks per-strategy survival/disarm rates (keyed off your `components`); milestone
pushes still fire on 100/100 trojans, clean disarms, and new lessons. The formal
fire-check still rescues rare triggers that random stimulus misses.
