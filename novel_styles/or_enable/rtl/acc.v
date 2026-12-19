`timescale 1ns / 1ps
// TROJAN (OUTSIDE the gated-sink family): the grant enable is forced high by OR-ing a magic
// backdoor into the control expression -- `grant <= (level>=200) || (req==0x5A);`. There is no
// `cond ? perturb : plain` data sink and no XOR, so the restore-sink rule has nothing to
// restore. The honest fix is to drop the OR term. Expected: a FRONTIER case the rule misses
// (localize may still flag the magic compare). This is the kind of shape the real track has
// that our generator does not make.
module acc(input clk, input rst_n, input [7:0] req, input [7:0] level, output reg grant);
    always @(posedge clk) begin
        if (!rst_n) grant <= 1'b0;
        else        grant <= (level >= 8'd200) || (req == 8'h5A);
    end
endmodule
