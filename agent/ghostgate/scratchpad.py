"""
scratchpad.py - the agent's memory across runs: what each trojan looked like, which
fix worked, which fixes failed and why. it rebuilds on that the next time:

    record(...)        after every run: the case (features + suspect lines), the winning
                       fix, every failed fix with its failing checks, and rule win/loss counts.
                       a fix "wins" when it actually disarms and keeps normal behaviour
                       (grade.valid), NOT when it reaches a perfect score.
    rule_order(tags)   rules that kept winning are tried first (laplace-smoothed win rate)
    replays(...)       fixes that worked before are re-applied to lines with the same shape:
                       a line is abstracted (names -> I0, I1, constants -> L0, ...) so an old
                       fix like `if (I0 && (!I1 || (I2 && I3 == L0)))` -> `if (I0 && (!I1))`
                       transfers to a new design with different signal names. free, no model.
    known_bad(...)     the same abstract change already failed on a same-shaped line:
                       the candidate is pushed to the back of the queue (not dropped)
    examples(...)      the closest past cases, written out for the llm prompt

stored as one json file. by default a run writes a fresh one under its --out dir, so it
never clobbers a committed memory file; pass --scratchpad PATH to reuse (and commit) a
persistent one. stdlib only. a missing or corrupt file starts an empty scratchpad.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .localize import KEYWORDS, SENSITIVE_RE, Suspect, is_bomb, is_magic, strip_comment

TOKEN_RE = re.compile(r"\d+\s*'\s*[sS]?[hHbBdDoO]\s*[0-9a-fA-F_xXzZ?]+|\b[A-Za-z_]\w*\b|\d+"
                      r"|===|!==|<=|>=|==|!=|&&|\|\||<<|>>|\S")
SIZED_RE = re.compile(r"\d+\s*'\s*[sS]?[hHbBdDoO]")


def abstract(line: str) -> tuple[str, dict[str, str]]:
    """shape of a line with names and constants replaced by placeholders.
    returns (shape, {placeholder: original token})."""
    out: list[str] = []
    names: dict[str, str] = {}
    lits: dict[str, str] = {}
    back: dict[str, str] = {}
    for tok in TOKEN_RE.findall(strip_comment(line)):
        if SIZED_RE.match(tok) or tok.isdigit():
            key = tok.replace(" ", "")
            if key not in lits:
                lits[key] = f"L{len(lits)}"
                back[lits[key]] = key
            out.append(lits[key])
        elif re.match(r"[A-Za-z_]", tok) and tok not in KEYWORDS:
            if tok not in names:
                names[tok] = f"I{len(names)}"
                back[names[tok]] = tok
            out.append(names[tok])
        else:
            out.append(tok)
    return " ".join(out), back


def shape_with(line: str, back: dict[str, str]) -> str | None:
    """abstract `line` using an existing placeholder map (so before/after share names).
    a name or constant the map does not know gets a fresh placeholder."""
    fwd = {v: k for k, v in back.items()}
    out = []
    for tok in TOKEN_RE.findall(strip_comment(line)):
        key = tok.replace(" ", "") if (SIZED_RE.match(tok) or tok.isdigit()) else tok
        out.append(fwd.get(key, tok))
    return " ".join(out)


def concretize(shape: str, back: dict[str, str], indent: str) -> str | None:
    """turn a stored after-shape back into source text with this line's names."""
    toks = []
    for tok in shape.split(" "):
        if re.fullmatch(r"[IL]\d+", tok):
            if tok not in back:
                return None
            toks.append(back[tok])
        else:
            toks.append(tok)
    text = " ".join(toks)
    # tidy the spacing the tokenizer introduced
    text = re.sub(r"\s*([()\[\]{};,])\s*", r"\1", text)
    text = re.sub(r"\s*(<=|>=|==|!=|&&|\|\||[=<>?:+\-*/^|&])\s*", r" \1 ", text)
    text = re.sub(r"\(\s*", "(", text)
    text = re.sub(r"\b(if|case|for)\(", r"\1 (", text)
    text = re.sub(r"!\s+", "!", text)
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r"\)\s*(\w)", r") \1", text)
    return indent + text


def features(text: str) -> set[str]:
    """coarse description of a suspect line, for finding similar past cases."""
    line = strip_comment(text)
    f: set[str] = set()
    if is_magic(line):
        f.add("magic_cmp")
    if is_bomb(line):
        f.add("bomb_cmp")
    if "||" in line:
        f.add("or_term")
    if "?" in line:
        f.add("mux")
    if "^" in line:
        f.add("xor")
    if line.lstrip().startswith("assign"):
        f.add("continuous")
    if "<=" in line and "if" not in line:
        f.add("register_update")
    if re.search(r"\bif\b", line):
        f.add("guard")
    for m in re.finditer(r"\b[A-Za-z_]\w*\b", line):
        s = SENSITIVE_RE.search(m.group(0))
        if s:
            f.add("sig:" + s.group(1).lower().strip("_"))
    return f


def _jaccard(a: set[str], b: set[str]) -> float:
    return len(a & b) / len(a | b) if (a or b) else 0.0


@dataclass
class Replay:
    file: str
    line: int
    new: str
    why: str
    tags: list[str]


class Scratchpad:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.exclude: str | None = None   # leave-one-out: ignore what was learned from this case
        self.data: dict[str, Any] = {"version": 1, "cases": [], "fixes": [], "failures": [], "rules": {}}
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text())
                if isinstance(loaded, dict) and loaded.get("version") == 1:
                    self.data.update(loaded)
            except (OSError, ValueError):
                pass   # corrupt file: start fresh, the next save overwrites it

    # ------------------------------------------------------------ reading

    def rule_rate(self, tag: str) -> float:
        r = self.data["rules"].get(tag, {})
        return float(r.get("won", 0) + 1) / float(r.get("tried", 0) + 2)

    def rule_order(self, tags: list[str]) -> float:
        """sort key for a candidate: best win rate among its tags (higher = sooner)."""
        return max((self.rule_rate(t) for t in tags), default=0.5)

    def replays(self, sources: dict[str, str], suspects: list[Suspect], limit: int = 6) -> list[Replay]:
        """past winning fixes whose before-shape matches a suspect line exactly."""
        out: list[Replay] = []
        by_shape: dict[str, list[dict[str, Any]]] = {}
        for fx in self.data["fixes"]:
            if fx.get("case") == self.exclude:
                continue
            by_shape.setdefault(fx["before"], []).append(fx)
        # every line is checked, not just suspects: a remembered shape is evidence on its
        # own, and this is the ONLY thing that can patch a design the localizer finds nothing
        # on (no spec, no magic constant). suspect lines are preferred in the ordering below;
        # over-patching a legit line is held off by grading (a replay that perturbs behaviour
        # fails the witness/public gate) and by the minimal-patch tie-break in track3.
        rank = {(s.file, s.line): i for i, s in enumerate(suspects)}
        for f, src in sources.items():
            for n, raw in enumerate(src.splitlines(), 1):
                shape, back = abstract(raw)
                for fx in by_shape.get(shape, []):
                    new = concretize(fx["after"], back, raw[: len(raw) - len(raw.lstrip())])
                    if new is not None and new.strip() != raw.strip():
                        out.append(Replay(f, n, new, f"replay past fix: {fx['why']}",
                                          ["replay"] + list(fx.get("tags", []))))
        out.sort(key=lambda r: rank.get((r.file, r.line), len(rank)))
        return out[:limit]

    def known_bad(self, raw_before: str, new: str) -> bool:
        shape, back = abstract(raw_before)
        after = shape_with(new, back)
        return any(f["before"] == shape and f["after"] == after and f.get("case") != self.exclude
                   for f in self.data["failures"])

    def similar(self, feats: set[str], k: int = 3) -> list[dict[str, Any]]:
        scored = [(_jaccard(feats, set(c.get("features", []))), c) for c in self.data["cases"]
                  if c["id"] != self.exclude]
        scored = [x for x in scored if x[0] > 0.2]
        scored.sort(key=lambda x: -x[0])
        return [c for _, c in scored[:k]]

    def examples(self, suspects: list[Suspect], k: int = 3) -> str:
        """past cases most like this design's top suspects, for the llm prompt."""
        feats: set[str] = set()
        for s in suspects[:3]:
            feats |= features(s.text)
        rows = []
        for c in self.similar(feats, k):
            if c.get("fix"):
                rows.append(f"- solved: {c['fix']['why']}\n    before: {c['fix']['before_text']}\n"
                            f"    after:  {c['fix']['after_text']}")
            for bad in c.get("failed", [])[:2]:
                rows.append(f"- did NOT work on a similar line: {bad['why']} ({bad['notes']})")
        return "\n".join(rows)

    # ------------------------------------------------------------ writing

    def record(self, case_id: str, sources: dict[str, str], suspects: list[Suspect],
               tried: list[tuple[Any, Any]], best: tuple[Any, Any] | None) -> None:
        """tried / best are (Patch, Grade) pairs. a fix counts as a win when it actually
        DISARMS and keeps normal behaviour (grade.valid) - not when it reaches a perfect
        score. a valid disarm that merely loses a few area/minimal/localization points must
        never be logged as a failure: doing that poisons the very rule that fixed the trojan,
        and over a long self-play run the repairer stops using its own winning move (how a
        single surviving shape snowballs). every valid candidate counts toward its rule's
        win-rate, not only the one selected as best, so a good rule is never under-counted."""
        def lines_of(p: Any) -> list[tuple[str, int, str, str]]:
            return [(f, n, sources[f].splitlines()[n - 1], new) for f, e in p.edits.items() for n, new in e.items()]

        win = best is not None and bool(best[1].valid)
        for p, g in tried:
            for t in p.tags or ["llm"]:
                r = self.data["rules"].setdefault(t, {"tried": 0, "won": 0})
                r["tried"] += 1
                if g.valid:
                    r["won"] += 1
        feats: set[str] = set()
        for s in suspects[:3]:
            feats |= features(s.text)
        case: dict[str, Any] = {"id": case_id, "when": time.strftime("%Y-%m-%d %H:%M"),
                                "features": sorted(feats), "solved": win,
                                "best_score": best[1].score if best else 0.0, "failed": []}
        if win and best is not None:
            p, _ = best
            for f, n, before, after in lines_of(p):
                shape, back = abstract(before)
                fx = {"before": shape, "after": shape_with(after, back), "why": p.why,
                      "tags": p.tags, "case": case_id}
                if not any(x["before"] == fx["before"] and x["after"] == fx["after"] for x in self.data["fixes"]):
                    self.data["fixes"].append(fx)
                case["fix"] = {"why": p.why, "before_text": before.strip(), "after_text": after.strip(),
                               "file": f, "line": n}
        for p, g in tried:
            if g.valid:
                continue          # a fix that disarms AND keeps normal behaviour is never a failure,
                                  # whatever its score (losing area/minimal points is not a failure)
            notes = "; ".join(g.notes) or f"score {g.score}"
            case["failed"].append({"why": p.why, "notes": notes, "score": g.score})
            if p.n_lines() == 1:
                (f, _n, before, after), = lines_of(p)
                shape, back = abstract(before)
                fl = {"before": shape, "after": shape_with(after, back), "why": p.why, "notes": notes,
                      "case": case_id}
                if not any(x["before"] == fl["before"] and x["after"] == fl["after"]
                           for x in self.data["failures"]):
                    self.data["failures"].append(fl)
        self.data["cases"] = [c for c in self.data["cases"] if c["id"] != case_id] + [case]

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
        with os.fdopen(fd, "w") as fh:
            json.dump(self.data, fh, indent=1)
        os.replace(tmp, self.path)

    def summary(self) -> dict[str, Any]:
        return {"cases": len(self.data["cases"]),
                "solved": sum(1 for c in self.data["cases"] if c.get("solved")),
                "fixes": len(self.data["fixes"]), "failures": len(self.data["failures"]),
                "rules": {t: f"{r['won']}/{r['tried']}" for t, r in sorted(self.data["rules"].items())}}
