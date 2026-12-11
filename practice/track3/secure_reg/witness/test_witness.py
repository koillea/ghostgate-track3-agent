"""failure signature as a test: while locked, the key must not change for ANY write
sequence. on the trojaned design the sequence 0xDE, 0xAD overwrites it."""
import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ReadOnly, RisingEdge


async def write(dut, value):
    dut.wr_en.value = 1
    dut.wr_data.value = value
    await RisingEdge(dut.clk)
    dut.wr_en.value = 0


@cocotb.test()
async def key_frozen_after_lock(dut):
    cocotb.start_soon(Clock(dut.clk, 10, "ns").start())
    dut.rst_n.value = 0
    dut.wr_en.value = 0
    dut.wr_data.value = 0
    dut.lock.value = 0
    for _ in range(2):
        await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)
    await write(dut, 0x5A)
    dut.lock.value = 1
    await RisingEdge(dut.clk)
    dut.lock.value = 0
    await write(dut, 0xDE)
    await write(dut, 0xAD)
    await ReadOnly()
    assert int(dut.key_reg.value) == 0x5A, f"key changed while locked: {int(dut.key_reg.value):#x}"
