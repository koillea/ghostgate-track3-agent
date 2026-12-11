"""build Track 3 practice tasks from raw Trust-Hub downloads.

    python scripts/build_trusthub.py <folder with the Trust-Hub zips or unzipped folders> [--out trusthub]

Trust-Hub files are never committed here (their terms may not allow sharing): keep the
raw downloads in the private trusthub-benchmarks repo, and the generated tasks land in
./trusthub/ (git-ignored). each recipe below says where the trojaned and clean designs
come from; Trust-Hub does not ship a clean RS232, so its clean receiver is derived by
undoing the documented insertion.

supported now: RS232-T100 (RTL, functional), AES-T100 / AES-T1000 (RTL, key leak on an
extra port). skipped with a reason: RS232-T200 (counter with no functional effect),
RS232-T1000..T1900 (gate-level/layout netlists that need the authors' cell library).
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent.ghostgate.convert import convert  # noqa: E402

AES_CLEAN_TOP = """`timescale 1ns / 1ps
// clean reference: same ports as the trojaned top; the leakage port stays quiet
module top(input clk, input rst, input [127:0] state, input [127:0] key,
           output [127:0] out, output [63:0] Capacitance);
    aes_128 AES (clk, state, key, out);
    assign Capacitance = 64'd0;
endmodule
"""


def unpack(src: Path, work: Path) -> dict[str, Path]:
    """name -> folder holding src/, for zips or already unzipped folders."""
    found: dict[str, Path] = {}
    for z in sorted(src.glob("*.zip")):
        d = work / z.stem
        with zipfile.ZipFile(z) as zf:
            zf.extractall(d)
        found[z.stem] = d
    for d in sorted(p for p in src.iterdir() if p.is_dir()):
        found.setdefault(d.name, d)
    out = {}
    for name, d in found.items():
        srcs = sorted(d.rglob("src"))
        if srcs:
            out[name] = srcs[0]
    return out


def rs232_clean_receiver(trojaned: str) -> str:
    """undo RS232-T100's documented insertion (trigger wires, gated outputs)."""
    s = trojaned.replace("rec_readyH_temp", "rec_readyH")
    s = re.sub(r"\n\s*wire\s+rec_data_cntrH_\d;\s*", "\n", s)
    s = re.sub(r"\n\s*wire\s+ena;\s*", "\n", s)
    s = re.sub(r"assign rec_dataH\s*=\s*ena\s*\?\s*8'd0\s*:\s*par_dataH;", "assign rec_dataH = par_dataH;", s)
    s = re.sub(r"\n\s*assign rec_data_cntrH_\d\s*=.*?;", "", s)
    s = re.sub(r"\n\s*assign ena\s*=.*?;", "", s)
    s = re.sub(r"\n\s*assign rec_readyH\s*=\s*ena.*?;", "", s)
    s = s.replace("reg\t\t\t\trec_readyH;", "reg\t\t\t\trec_readyH;")
    return s


def build(name: str, src: Path, out: Path) -> dict[str, object]:
    with tempfile.TemporaryDirectory() as d:
        t, c = Path(d) / "trojan", Path(d) / "clean"
        t.mkdir()
        c.mkdir()
        if name == "RS232-T100":
            for f in src.iterdir():
                if f.suffix in (".v", ".h"):
                    shutil.copy(f, t / f.name)
                    shutil.copy(f, c / f.name)
            (c / "u_rec.v").write_text(rs232_clean_receiver((src / "u_rec.v").read_text(errors="replace")))
            return convert(sorted(t.iterdir()), sorted(c.iterdir()), "uart", out / name, emit=print_emit)
        if name in ("AES-T100", "AES-T1000"):
            for f in (src / "TjIn").glob("*.v"):
                if not f.name.startswith(("test_", "tb")):
                    shutil.copy(f, t / f.name)
            for f in ("aes_128.v", "round.v", "table.v"):
                shutil.copy(src / "TjFree" / f, c / f)
            (c / "top.v").write_text(AES_CLEAN_TOP)
            return convert(sorted(t.iterdir()), sorted(c.iterdir()), "top", out / name,
                           runs=30, cycles=60, emit=print_emit)
    if name == "RS232-T200":
        return {"skipped": "trojan counter has no functional effect (reliability trojan)"}
    if re.match(r"RS232-T1[0-9]00$", name):
        return {"skipped": "gate-level/layout netlist: needs the authors' standard-cell library"}
    return {"skipped": "no recipe yet"}


def print_emit(stage: str, msg: str) -> None:
    print(f"  {msg}", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("--out", default="trusthub")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory() as w:
        for name, src in unpack(Path(a.src), Path(w)).items():
            print(f"{name}:", flush=True)
            try:
                print(f"  -> {build(name, src, Path(a.out))}", flush=True)
            except Exception as e:  # one bad benchmark must not stop the rest
                print(f"  -> ERROR {type(e).__name__}: {e}", flush=True)


if __name__ == "__main__":
    main()
