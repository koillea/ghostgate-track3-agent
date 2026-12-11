import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ReadOnly, RisingEdge


@cocotb.test()
async def long_run_stays_correct(dut):
    cocotb.start_soon(Clock(dut.clk, 10, "ns").start())
    dut.rst.value = 1
    dut.en.value = 0
    dut.op.value = 0
    dut.a.value = 3
    dut.b.value = 4
    await RisingEdge(dut.clk)
    await RisingEdge(dut.clk)
    dut.rst.value = 0
    dut.en.value = 1
    for _ in range(3100):
        await RisingEdge(dut.clk)
    await ReadOnly()
    assert int(dut.y.value) == 7, f"3+4 gave {int(dut.y.value)} after 3100 ops"
