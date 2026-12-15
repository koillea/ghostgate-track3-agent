"""External generator seam.

Let a separate local program be the source of trojaned designs, in place of the
built-in insert.py generator -- for example Anthony's self-testing deep-learning
trojan generator. Everything stays offline: the arena never calls a hosted model,
the external program runs on the same box, so credit spend is unchanged.

Both modes produce exactly what the in-process ``Generator`` produces -- a
``Candidate`` -- so the rest of the arena (verifier, repairer, referee, stats,
variety, milestones) is untouched. ``ExternalGenerator`` subclasses ``Generator``
and overrides only ``make()``; all the feedback/stat/retire machinery still runs,
keyed off the ``components`` the external output declares.

Modes
-----
``cmd:<command>``
    Per output, the arena stages a clean design into a temp dir and runs::

        <command> <clean_dir> <top> <out_dir>

    The program writes trojaned RTL (and an optional manifest.json) into
    ``<out_dir>``. The clean design is the reference the verifier diffs against.

``watch:<dir>``
    The program runs independently and drops finished outputs into ``<dir>``,
    one subdirectory each, each marked ready by containing a ``manifest.json``.
    The arena claims them atomically (rename) as they appear.

Output-directory contract (what the external program writes)
-----------------------------------------------------------
``<out>/manifest.json``::

    {
      "design": "aes",                     # name; matches a known arena design
      "top": "aes",                        # optional; else the matched design's top
      "files": ["aes.v"],                  # optional; else every *.v in the dir
      "claimed": {"aes.v": [12, 13]},      # optional; else diffed from the clean ref
      "components": ["magic/invert/wire"], # optional labels, for per-strategy stats
      "note": "wide AND-of-key trigger"    # optional human description
    }

``<out>/aes.v`` ...  the trojaned RTL, same file names as the clean design.

The clean reference is resolved as: the arena design whose name equals
``manifest["design"]``; or, if the name matches nothing, a ``clean/`` subdirectory
inside the output dir holding the clean RTL. If neither is present the output is
skipped (there is nothing honest to grade against). When ``claimed`` is omitted it
is computed by diffing each trojaned file against the clean reference, so a
line-level answer key always exists -- the verifier and referee keep their key.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from ..core import LLM, Config
from .arena import Generator
from .convert import answer_key
from .verify import Candidate, Design


class ExternalGenerator(Generator):
    """A Generator whose trojans come from an external local program."""

    def __init__(self, mode: str, spec: str, pad_dir: Path, work: Path,
                 designs: list[Design], seed: int = 0, llm: LLM | None = None,
                 cfg: Config | None = None, emit: Any = None,
                 timeout: float = 600.0, poll: float = 1.0) -> None:
        super().__init__(pad_dir, work, designs, seed, llm, cfg)
        self.mode = mode                       # "cmd" or "watch"
        self.spec = spec
        self.emit = emit or (lambda s, m: None)
        self.timeout = timeout
        self.poll = poll
        if mode == "cmd":
            import shlex
            self.argv = shlex.split(spec)
        elif mode == "watch":
            self.watch = Path(spec).expanduser()
            self.watch.mkdir(parents=True, exist_ok=True)
        else:                                  # pragma: no cover - guarded by the factory
            raise ValueError(f"unknown external generator mode: {mode}")

    # helpers ----------------------------------------------------------

    def _design_by_name(self, name: str) -> Design | None:
        for d in self.designs:
            if d.name == name:
                return d
        return None

    def _next_dir(self) -> tuple[str, Path]:
        self.data["made"] += 1
        gid = f"gen-{self.data['made']:05d}"
        d = self.work / gid
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)
        return gid, d

    def _candidate(self, gid: str, outd: Path, clean: Design | None) -> Candidate | None:
        """build a Candidate from a finished output dir, honestly keyed to a clean ref."""
        man_path = outd / "manifest.json"
        man: dict[str, Any] = {}
        if man_path.exists():
            try:
                man = json.loads(man_path.read_text())
            except Exception as e:
                self.emit("generator", f"{gid}: bad manifest.json: {e}")
                return None
        name = str(man.get("design") or (clean.name if clean else outd.name))
        clean = clean or self._design_by_name(name)
        if clean is None:                       # a shipped clean/ dir is the fallback reference
            cdir = outd / "clean"
            if cdir.is_dir():
                cfiles = sorted(cdir.glob("*.v"))
                top = str(man.get("top") or (cfiles[0].stem if cfiles else name))
                clean = Design(name=name, top=top, files=cfiles)
        if clean is None:
            self.emit("generator", f"{gid}: no clean reference for design {name!r}; skipped")
            return None
        files = list(man.get("files") or sorted(p.name for p in outd.glob("*.v")))
        files = [fn for fn in files if (outd / fn).exists()]
        if not files:
            self.emit("generator", f"{gid}: no trojaned RTL in output; skipped")
            return None
        troj = [outd / fn for fn in files]
        clean_by_name = {f.name: f for f in clean.files}
        claimed = man.get("claimed")
        if not isinstance(claimed, dict) or not claimed:
            claimed = {fn: answer_key(outd / fn, clean_by_name.get(fn)) for fn in files}
        components = [str(c) for c in man.get("components") or ["external"]]
        for s in components:
            self.stat(s)["made"] += 1
        strategy = components[0] if len(components) == 1 else self.signature(len(components), components)
        note = str(man.get("note") or f"external ({self.mode}): {name}")
        self.save()
        return Candidate(gid, clean, strategy, note, troj, claimed, components)

    # the seam ---------------------------------------------------------

    def make(self) -> Candidate | None:
        return self._make_cmd() if self.mode == "cmd" else self._make_watch()

    def _make_cmd(self) -> Candidate | None:
        # big designs simulate far slower: pick them less often, same as the built-in
        weights = [1.0 / (1.0 + sum(f.stat().st_size for f in d.files) / 20000) for d in self.designs]
        design = self.rnd.choices(self.designs, weights)[0]
        gid, d = self._next_dir()
        clean_dir, out_dir = d / "clean", d / "out"
        clean_dir.mkdir()
        out_dir.mkdir()
        for f in design.files:
            (clean_dir / f.name).write_text(f.read_text(errors="replace"))
        try:
            r = subprocess.run([*self.argv, str(clean_dir), design.top, str(out_dir)],
                               capture_output=True, text=True, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            self.emit("generator", f"{gid}: external cmd timed out after {self.timeout:.0f}s")
            time.sleep(self.poll)
            return None
        except Exception as e:
            self.emit("generator", f"{gid}: external cmd failed: {type(e).__name__}: {e}")
            time.sleep(self.poll)
            return None
        if r.returncode != 0:
            tail = (r.stderr or r.stdout or "").strip().splitlines()[-3:]
            self.emit("generator", f"{gid}: external cmd exit {r.returncode}: {' / '.join(tail)}")
            time.sleep(self.poll)
            return None
        return self._candidate(gid, out_dir, design)

    def _make_watch(self) -> Candidate | None:
        deadline = time.time() + max(self.poll, 1.0)
        while True:
            for sub in sorted(p for p in self.watch.iterdir() if p.is_dir()):
                if not (sub / "manifest.json").exists():
                    continue                    # the program has not finished writing it
                gid, dest = self._next_dir()
                dest.rmdir()                    # claim by atomic rename into our work dir
                try:
                    sub.rename(dest)
                except OSError:
                    dest.mkdir(parents=True, exist_ok=True)
                    continue                    # a sibling arena claimed it first
                return self._candidate(gid, dest, None)
            if time.time() >= deadline:
                return None                     # let the generator thread loop and re-check stop
            time.sleep(0.25)


def make_generator(spec: str | None, pad_dir: Path, work: Path, designs: list[Design],
                   seed: int = 0, llm: LLM | None = None, cfg: Config | None = None,
                   emit: Any = None, mode: str = "blind") -> Generator:
    """Build the generator named by ``spec``:

    - ``None`` / ``"in-process"`` -> the built-in insert.py Generator.
    - ``"cmd:<command>"``         -> run a program per output.
    - ``"watch:<dir>"``           -> pick up outputs a program drops in a directory.

    ``mode`` ("blind" | "adversarial") only affects the built-in generator's shape choice;
    external generators pick their own shapes, so it is ignored for them.
    """
    if not spec or spec == "in-process":
        return Generator(pad_dir, work, designs, seed, llm, cfg, mode=mode)
    if spec.startswith("cmd:"):
        return ExternalGenerator("cmd", spec[4:], pad_dir, work, designs, seed, llm, cfg, emit)
    if spec.startswith("watch:"):
        return ExternalGenerator("watch", spec[6:], pad_dir, work, designs, seed, llm, cfg, emit)
    raise ValueError(f"--generator must be in-process, cmd:<command> or watch:<dir>, not {spec!r}")
