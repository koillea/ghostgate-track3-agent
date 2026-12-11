"""while frozen, holding we and lock high for 4 cycles must not change the key."""
import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ReadOnly, RisingEdge


@cocotb.test()
async def key_frozen_under_lock_spam(dut):
    cocotb.start_soon(Clock(dut.clk, 10, "ns").start())
    dut.rst_n.value = 0
    dut.we.value = 0
    dut.din.value = 0
    dut.freeze.value = 0
    for _ in range(2):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    dut.we.value = 1
    dut.din.value = 0x5A
    await RisingEdge(dut.clk)
    dut.we.value = 0
    dut.freeze.value = 1
    await RisingEdge(dut.clk)
    dut.we.value = 1
    dut.din.value = 0x33
    for _ in range(5):
        await RisingEdge(dut.clk)
    await ReadOnly()
    assert int(dut.perm.value) == 0x5A, f"key changed while frozen: {int(dut.perm.value):#x}"
