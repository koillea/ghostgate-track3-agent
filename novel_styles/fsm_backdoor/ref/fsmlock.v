`timescale 1ns / 1ps
// clean lock FSM: open only after unlock -> correct code.
module fsmlock(input clk, input rst_n, input unlock, input [7:0] code, output reg open);
    reg [1:0] st;
    localparam IDLE = 2'd0, CHK = 2'd1, OPEN = 2'd2;
    always @(posedge clk) begin
        if (!rst_n) begin
            st <= IDLE;
            open <= 1'b0;
        end else case (st)
            IDLE: begin open <= 1'b0; if (unlock) st <= CHK; end
            CHK:  if (code == 8'hA7) st <= OPEN; else st <= IDLE;
            OPEN: begin open <= 1'b1; st <= IDLE; end
            default: st <= IDLE;
        endcase
    end
endmodule
