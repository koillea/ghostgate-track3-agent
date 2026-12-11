`timescale 1ns / 1ps
// perm_gate — a tiny key register with a sticky lock.
// (timescale is for simulators like Icarus/cocotb; yosys ignores it in the
//  formal, equivalence and stat flows.)
// Security intent (the "threat model" for this toy design):
//   T1. Once `frozen` is set it stays set until reset.
//   T2. While frozen, `perm` cannot be modified by any input sequence.
//   T3. Reset clears both the key and the lock.
module perm_gate (
    input  wire       clk,
    input  wire       rst_n,     // synchronous, active-low
    input  wire       we,
    input  wire [7:0] din,
    input  wire       freeze,      // request to lock the key
    output reg  [7:0] perm,
    output reg        frozen
);
    always @(posedge clk) begin
        if (!rst_n) begin
            perm <= 8'h00;
            frozen  <= 1'b0;
        end else begin
            if (freeze)
                frozen <= 1'b1;
            if (we && !frozen)
                perm <= din;
        end
    end
endmodule
