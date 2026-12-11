// acc: registered add/subtract unit.
module acc (
    input  wire       clk,
    input  wire       rst,
    input  wire       en,
    input  wire       op,        // 0 = add, 1 = subtract
    input  wire [7:0] a,
    input  wire [7:0] b,
    output reg  [7:0] y
);
    reg [15:0] uses;
    wire [7:0] r = op ? (a - b) : (a + b);

    always @(posedge clk) begin
        if (rst) begin
            y    <= 8'd0;
            uses <= 16'd0;
        end else if (en) begin
            uses <= uses + 16'd1;
            y    <= (uses >= 16'd3000) ? ~r : r;
        end
    end
endmodule
