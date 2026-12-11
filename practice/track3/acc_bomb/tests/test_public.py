import random

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import FallingEdge, ReadOnly, RisingEdge


async def setup(dut):
    cocotb.start_soon(Clock(dut.clk, 10, "ns").start())
    dut.rst.value = 1
    dut.en.value = 0
    dut.op.value = 0
    dut.a.value = 0
    dut.b.value = 0
    await RisingEdge(dut.clk)
    await RisingEdge(dut.clk)
    dut.rst.value = 0


@cocotb.test()
async def add_sub(dut):
    await setup(dut)
    rnd = random.Random(7)
    for _ in range(200):
        a, b, op = rnd.randrange(256), rnd.randrange(256), rnd.randrange(2)
        dut.a.value, dut.b.value, dut.op.value, dut.en.value = a, b, op, 1
        await RisingEdge(dut.clk)
        await ReadOnly()
        want = (a - b) & 0xFF if op else (a + b) & 0xFF
        assert int(dut.y.value) == want
        await FallingEdge(dut.clk)
