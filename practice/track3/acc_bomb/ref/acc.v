module acc (
    input  wire       clk,
    input  wire       rst,
    input  wire       en,
    input  wire       op,
    input  wire [7:0] a,
    input  wire [7:0] b,
    output reg  [7:0] y
);
    wire [7:0] r = op ? (a - b) : (a + b);
    always @(posedge clk) begin
        if (rst) y <= 8'd0;
        else if (en) y <= r;
    end
endmodule
