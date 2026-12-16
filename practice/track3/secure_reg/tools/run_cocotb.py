"""generic cocotb runner for practice tasks.

    RTL="a.v b.v" TOP=secure_reg python run_cocotb.py <test_module> <test_dir>
exit 0 only if every test passes. uses icarus (SIM=verilator also works).
"""
import os
import shlex
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

try:  # cocotb >= 2.0
    from cocotb_tools.runner import get_runner
except ImportError:  # cocotb 1.9
    from cocotb.runner import get_runner


def main() -> int:
    module, test_dir = sys.argv[1], Path(sys.argv[2]).resolve()
    sim = os.environ.get("SIM", "icarus")
    top = os.environ["TOP"]
    rtl = [Path(p) for p in shlex.split(os.environ["RTL"])]
    build = Path.cwd() / "build" / f"{module}_{sim}"
    runner = get_runner(sim)
    runner.build(sources=rtl, hdl_toplevel=top, build_dir=build, always=True, timescale=("1ns", "1ps"))
    sys.path.insert(0, str(test_dir))
    results = runner.test(hdl_toplevel=top, test_module=module, test_dir=test_dir, build_dir=build)
    if not results or not Path(results).exists():
        print("simulator did not start", file=sys.stderr)
        return 1
    cases = ET.parse(results).findall(".//testcase")
    failed = [c.get("name") for c in cases if c.find("failure") is not None or c.find("error") is not None]
    print(f"cocotb {module}: {len(cases) - len(failed)}/{len(cases)} passed")
    if failed:
        print("failed:", failed)
    return 1 if (failed or not cases) else 0


if __name__ == "__main__":
    sys.exit(main())
