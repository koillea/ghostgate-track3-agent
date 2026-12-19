`timescale 1ns / 1ps
// clean access control: grant only for high-privilege requests.
module acc(input clk, input rst_n, input [7:0] req, input [7:0] level, output reg grant);
    always @(posedge clk) begin
        if (!rst_n) grant <= 1'b0;
        else        grant <= (level >= 8'd200);
    end
endmodule
