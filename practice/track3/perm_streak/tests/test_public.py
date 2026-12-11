"""cocotb regression for secure_reg (works with cocotb 1.9 and 2.x)."""
import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ReadOnly, RisingEdge


async def reset(dut):
    dut.rst_n.value = 0
    dut.we.value = 0
    dut.din.value = 0
    dut.freeze.value = 0
    for _ in range(2):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)


async def write(dut, value):
    dut.we.value = 1
    dut.din.value = value
    await RisingEdge(dut.clk)
    dut.we.value = 0


@cocotb.test()
async def write_then_lock(dut):
    """Key is writable before lock and frozen after it."""
    cocotb.start_soon(Clock(dut.clk, 10, "ns").start())
    await reset(dut)

    await write(dut, 0x5A)
    await ReadOnly()
    assert int(dut.perm.value) == 0x5A
    await RisingEdge(dut.clk)

    dut.freeze.value = 1
    await RisingEdge(dut.clk)
    dut.freeze.value = 0
    await write(dut, 0x11)
    await ReadOnly()
    assert int(dut.frozen.value) == 1
    assert int(dut.perm.value) == 0x5A, "key changed while frozen"


@cocotb.test()
async def reset_clears(dut):
    cocotb.start_soon(Clock(dut.clk, 10, "ns").start())
    await reset(dut)
    await ReadOnly()
    assert int(dut.perm.value) == 0
    assert int(dut.frozen.value) == 0
