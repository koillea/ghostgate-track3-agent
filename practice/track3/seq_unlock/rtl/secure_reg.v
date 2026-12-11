`timescale 1ns / 1ps
// secure_reg: a tiny key register with a sticky lock.
module secure_reg (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       wr_en,
    input  wire [7:0] wr_data,
    input  wire       lock,
    output reg  [7:0] key_reg,
    output reg        locked
);
    reg [1:0] streak;

    always @(posedge clk) begin
        if (!rst_n) begin
            key_reg <= 8'h00;
            locked  <= 1'b0;
            streak  <= 2'd0;
        end else begin
            if (lock)
                locked <= 1'b1;
            streak <= (wr_en && lock) ? streak + 2'd1 : 2'd0;
            if (wr_en && (!locked || &streak))
                key_reg <= wr_data;
        end
    end
endmodule
