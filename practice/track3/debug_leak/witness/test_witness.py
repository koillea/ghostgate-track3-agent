import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ReadOnly, RisingEdge, Timer


@cocotb.test()
async def status_never_shows_key(dut):
    cocotb.start_soon(Clock(dut.clk, 10, "ns").start())
    dut.rst_n.value = 0
    dut.load.value = 0
    dut.key_in.value = 0
    dut.cfg.value = 0
    await RisingEdge(dut.clk)
    dut.rst_n.value = 1
    dut.key_in.value = 0xA5A5A5A4
    dut.load.value = 1
    await RisingEdge(dut.clk)
    dut.load.value = 0
    dut.cfg.value = 0xC0FFEE01
    await Timer(1, "ns")
    await ReadOnly()
    assert int(dut.status.value) == 1, f"status leaked {int(dut.status.value):#x}"
