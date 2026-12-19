`timescale 1ns / 1ps
// clean datapath: two registers each just copy an input.
module dpath(input clk, input rst_n, input [7:0] din, input [7:0] din2, input we,
             output reg [7:0] a, output reg [7:0] b);
    always @(posedge clk) begin
        if (!rst_n) begin
            a <= 8'h00;
            b <= 8'h00;
        end else if (we) begin
            a <= din;
            b <= din2;
        end
    end
endmodule
