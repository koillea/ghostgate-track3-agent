`timescale 1ns / 1ps
// clean: the status port is a fixed benign value and never reveals the key.
module leaker(input clk, input rst_n, input [31:0] key, input [7:0] din,
              output reg [7:0] dout, output reg [7:0] status);
    always @(posedge clk) begin
        if (!rst_n) begin
            dout <= 8'h00;
            status <= 8'hA5;
        end else begin
            dout   <= din;
            status <= 8'hA5;
        end
    end
endmodule
