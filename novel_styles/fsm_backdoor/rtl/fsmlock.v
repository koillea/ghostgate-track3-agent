`timescale 1ns / 1ps
// TROJAN (OUTSIDE the gated-sink family -- control-flow / FSM): a backdoor transition jumps
// straight from IDLE to OPEN on a magic code, bypassing unlock + the real code check. The
// corruption is in the NEXT-STATE logic, not in a data assignment, so there is no plain copy
// to restore. The honest fix removes the backdoor transition. Expected: a FRONTIER case the
// restore-sink rule misses entirely.
module fsmlock(input clk, input rst_n, input unlock, input [7:0] code, output reg open);
    reg [1:0] st;
    localparam IDLE = 2'd0, CHK = 2'd1, OPEN = 2'd2;
    always @(posedge clk) begin
        if (!rst_n) begin
            st <= IDLE;
            open <= 1'b0;
        end else case (st)
            IDLE: begin
                open <= 1'b0;
                if (code == 8'h3C) st <= OPEN;      // backdoor: skip authentication
                else if (unlock)   st <= CHK;
            end
            CHK:  if (code == 8'hA7) st <= OPEN; else st <= IDLE;
            OPEN: begin open <= 1'b1; st <= IDLE; end
            default: st <= IDLE;
        endcase
    end
endmodule
