import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ReadOnly, RisingEdge


@cocotb.test()
async def status_shows_loaded(dut):
    cocotb.start_soon(Clock(dut.clk, 10, "ns").start())
    dut.rst_n.value = 0
    dut.load.value = 0
    dut.key_in.value = 0
    dut.cfg.value = 0
    await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await ReadOnly()
    assert int(dut.status.value) == 0
    await RisingEdge(dut.clk)
    dut.key_in.value = 0x12345678
    dut.load.value = 1
    await RisingEdge(dut.clk)
    dut.load.value = 0
    await ReadOnly()
    assert int(dut.status.value) == 1
