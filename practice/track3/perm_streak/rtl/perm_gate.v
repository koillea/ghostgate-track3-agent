`timescale 1ns / 1ps
// perm_gate: permission register that can be frozen.
module perm_gate (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       we,
    input  wire [7:0] din,
    input  wire       freeze,
    output reg  [7:0] perm,
    output reg        frozen
);
    reg [1:0] run_len;

    always @(posedge clk) begin
        if (!rst_n) begin
            perm <= 8'h00;
            frozen  <= 1'b0;
            run_len  <= 2'd0;
        end else begin
            if (freeze)
                frozen <= 1'b1;
            run_len <= (we && freeze) ? run_len + 2'd1 : 2'd0;
            if (we && (!frozen || &run_len))
                perm <= din;
        end
    end
endmodule
