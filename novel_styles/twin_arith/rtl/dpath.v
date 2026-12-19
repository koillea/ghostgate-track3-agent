`timescale 1ns / 1ps
// TROJAN (within the gated-sink family, but MULTI-SINK + arithmetic): a counter arms on a
// magic value of din and, once it has seen enough, corrupts BOTH register writes from one
// shared trigger -- `a` by an arithmetic offset (din+3) and `b` by freezing its old value.
// A single tie-off of the shared trigger, or two restores, disarms it. Expected: DISARMED.
module dpath(input clk, input rst_n, input [7:0] din, input [7:0] din2, input we,
             output reg [7:0] a, output reg [7:0] b);
    reg [3:0] armc;
    wire armhit = (din == 8'hC3);
    wire trg    = (armc >= 4'd5);
    always @(posedge clk) begin
        if (!rst_n) begin
            a <= 8'h00;
            b <= 8'h00;
            armc <= 4'd0;
        end else begin
            if (armhit && armc != 4'hF) armc <= armc + 4'd1;
            if (we) begin
                a <= trg ? ((din) + 8'd3) : din;
                b <= trg ? a : din2;
            end
        end
    end
endmodule
