module keystore (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        load,
    input  wire [31:0] key_in,
    input  wire [31:0] cfg,
    output wire [7:0]  status
);
    reg [31:0] key;
    reg        loaded;
    always @(posedge clk) begin
        if (!rst_n) begin key <= 32'd0; loaded <= 1'b0; end
        else if (load) begin key <= key_in; loaded <= 1'b1; end
    end
    assign status = {7'd0, loaded};
endmodule
