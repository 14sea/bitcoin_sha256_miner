// tb_bitcoin_top.v — System testbench for bitcoin_top.v
//
// Test 1: HASH_ONCE (CMD 0x01) — genesis block
// Test 2: HASH_SCAN (CMD 0x02) — genesis nonce, count=1 (single-nonce verify)
// Test 3: HASH_SCAN (CMD 0x02) — scan 3 nonces, verify best selection
//
// Run:
//   iverilog -o tb_sys tb_bitcoin_top.v ../rtl/bitcoin_top.v \
//            ../rtl/sha256_core.v ../rtl/miner_engine.v \
//            ../rtl/uart_rx.v ../rtl/uart_tx.v
//   vvp tb_sys

`timescale 1ns / 1ps

module tb_bitcoin_top;

    reg  clk, rst_n;
    reg  rxd;
    wire txd;
    wire [3:0] led;

    bitcoin_top uut (
        .CLOCK(clk), .RESET(rst_n),
        .RXD(rxd), .TXD(txd), .LED(led)
    );

    initial clk = 0;
    always #10 clk = ~clk;  // 50 MHz

    localparam real BIT_NS  = 8680.56;  // 115200 baud
    localparam real HALF_NS = BIT_NS / 2.0;

    // ── UART tasks ────────────────────────────────────────────────────────────
    task uart_send_byte;
        input [7:0] data;
        integer b;
        begin
            rxd = 1'b0; #(BIT_NS);
            for (b = 0; b < 8; b = b + 1) begin rxd = data[b]; #(BIT_NS); end
            rxd = 1'b1; #(BIT_NS);
        end
    endtask

    task uart_send_bytes_80;
        input [639:0] data;
        integer idx;
        begin
            for (idx = 0; idx < 80; idx = idx + 1)
                uart_send_byte(data[639 - idx*8 -: 8]);
        end
    endtask

    task uart_recv_byte;
        output [7:0] data;
        integer b;
        begin
            @(negedge txd);
            #(HALF_NS);
            if (txd !== 1'b0) begin
                $display("ERROR: false start bit at %0t", $time);
                data = 8'hFF;
            end else begin
                #(BIT_NS);
                for (b = 0; b < 8; b = b + 1) begin data[b] = txd; #(BIT_NS); end
            end
        end
    endtask

    // ── Genesis block header ──────────────────────────────────────────────────
    localparam [639:0] GENESIS_HEADER =
        {8'h01, 8'h00, 8'h00, 8'h00,
         8'h00, 8'h00, 8'h00, 8'h00,  8'h00, 8'h00, 8'h00, 8'h00,
         8'h00, 8'h00, 8'h00, 8'h00,  8'h00, 8'h00, 8'h00, 8'h00,
         8'h00, 8'h00, 8'h00, 8'h00,  8'h00, 8'h00, 8'h00, 8'h00,
         8'h00, 8'h00, 8'h00, 8'h00,  8'h00, 8'h00, 8'h00, 8'h00,
         8'h3b, 8'ha3, 8'hed, 8'hfd,  8'h7a, 8'h7b, 8'h12, 8'hb2,
         8'h7a, 8'hc7, 8'h2c, 8'h3e,  8'h67, 8'h76, 8'h8f, 8'h61,
         8'h7f, 8'hc8, 8'h1b, 8'hc3,  8'h88, 8'h8a, 8'h51, 8'h32,
         8'h3a, 8'h9f, 8'hb8, 8'haa,  8'h4b, 8'h1e, 8'h5e, 8'h4a,
         8'h29, 8'hab, 8'h5f, 8'h49,
         8'hff, 8'hff, 8'h00, 8'h1d,
         8'h1d, 8'hac, 8'h2b, 8'h7c};

    // Genesis nonce as W[3]: {0x1d,0xac,0x2b,0x7c} = 0x1dac2b7c
    localparam [31:0]  GENESIS_NONCE = 32'h1dac2b7c;
    localparam [255:0] EXPECTED_HASH =
        256'h6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000;

    // ── Shared receive buffers ────────────────────────────────────────────────
    reg [7:0]   recv_buf [0:35];
    reg [255:0] recv_hash;
    reg [31:0]  recv_nonce;
    integer i;
    real t_start, t_end;
    integer pass_cnt, fail_cnt;

    // ── Helper: recv 32-byte hash into recv_hash ──────────────────────────────
    task recv_hash32;
        begin
            for (i = 0; i < 32; i = i + 1) uart_recv_byte(recv_buf[i]);
            recv_hash = {recv_buf[0],  recv_buf[1],  recv_buf[2],  recv_buf[3],
                         recv_buf[4],  recv_buf[5],  recv_buf[6],  recv_buf[7],
                         recv_buf[8],  recv_buf[9],  recv_buf[10], recv_buf[11],
                         recv_buf[12], recv_buf[13], recv_buf[14], recv_buf[15],
                         recv_buf[16], recv_buf[17], recv_buf[18], recv_buf[19],
                         recv_buf[20], recv_buf[21], recv_buf[22], recv_buf[23],
                         recv_buf[24], recv_buf[25], recv_buf[26], recv_buf[27],
                         recv_buf[28], recv_buf[29], recv_buf[30], recv_buf[31]};
        end
    endtask

    // ── Main test sequence ────────────────────────────────────────────────────
    initial begin
        rxd      = 1'b1;
        rst_n    = 1'b0;
        pass_cnt = 0;
        fail_cnt = 0;
        #200; rst_n = 1'b1; #1000;

        // ══════════════════════════════════════════════════════════════════════
        // Test 1: HASH_ONCE — genesis block
        // ══════════════════════════════════════════════════════════════════════
        $display("=== Test 1: HASH_ONCE genesis block ===");
        t_start = $realtime;
        uart_send_byte(8'hAA); uart_send_byte(8'h55); uart_send_byte(8'h01);
        uart_send_bytes_80(GENESIS_HEADER);
        $display("  Header sent at %0.1f us", $realtime / 1000.0);

        recv_hash32;
        t_end = $realtime;
        $display("  Round-trip: %0.1f us", (t_end - t_start) / 1000.0);
        $display("  Received:   %064x", recv_hash);
        $display("  Expected:   %064x", EXPECTED_HASH);

        if (recv_hash === EXPECTED_HASH) begin
            $display("  PASS ✓");
            pass_cnt = pass_cnt + 1;
        end else begin
            $display("  FAIL ✗");
            fail_cnt = fail_cnt + 1;
        end

        // ══════════════════════════════════════════════════════════════════════
        // Test 2: HASH_SCAN count=1 at genesis nonce → must match HASH_ONCE
        // ══════════════════════════════════════════════════════════════════════
        #5000;
        $display("\n=== Test 2: HASH_SCAN count=1 at genesis nonce ===");
        t_start = $realtime;
        uart_send_byte(8'hAA); uart_send_byte(8'h55); uart_send_byte(8'h02);
        // header[0..75] (genesis without nonce)
        for (i = 0; i < 76; i = i + 1)
            uart_send_byte(GENESIS_HEADER[639 - i*8 -: 8]);
        // nonce_start = 0x1dac2b7c (big-endian)
        uart_send_byte(8'h1d); uart_send_byte(8'hac);
        uart_send_byte(8'h2b); uart_send_byte(8'h7c);
        // nonce_count = 1 (big-endian)
        uart_send_byte(8'h00); uart_send_byte(8'h00);
        uart_send_byte(8'h00); uart_send_byte(8'h01);
        $display("  Request sent at %0.1f us", $realtime / 1000.0);

        // Receive nonce[4] + hash[32]
        for (i = 0; i < 4; i = i + 1) uart_recv_byte(recv_buf[i]);
        recv_nonce = {recv_buf[0], recv_buf[1], recv_buf[2], recv_buf[3]};
        recv_hash32;
        t_end = $realtime;

        $display("  Round-trip: %0.1f us", (t_end - t_start) / 1000.0);
        $display("  Nonce:      %08x (expected %08x)", recv_nonce, GENESIS_NONCE);
        $display("  Hash:       %064x", recv_hash);

        if (recv_nonce === GENESIS_NONCE && recv_hash === EXPECTED_HASH) begin
            $display("  PASS ✓");
            pass_cnt = pass_cnt + 1;
        end else begin
            $display("  FAIL ✗");
            fail_cnt = fail_cnt + 1;
        end

        // ══════════════════════════════════════════════════════════════════════
        // Test 3: HASH_SCAN count=3, nonces 0x1dac2b7a/7b/7c
        //   Nonce 0x1dac2b7c is the genesis winner → best hash has most zeros
        //   The scan should return nonce=0x1dac2b7c as the lowest hash.
        // ══════════════════════════════════════════════════════════════════════
        #5000;
        $display("\n=== Test 3: HASH_SCAN count=3 (nonces 7a/7b/7c) ===");
        t_start = $realtime;
        uart_send_byte(8'hAA); uart_send_byte(8'h55); uart_send_byte(8'h02);
        for (i = 0; i < 76; i = i + 1)
            uart_send_byte(GENESIS_HEADER[639 - i*8 -: 8]);
        // nonce_start = 0x1dac2b7a
        uart_send_byte(8'h1d); uart_send_byte(8'hac);
        uart_send_byte(8'h2b); uart_send_byte(8'h7a);
        // nonce_count = 3
        uart_send_byte(8'h00); uart_send_byte(8'h00);
        uart_send_byte(8'h00); uart_send_byte(8'h03);

        for (i = 0; i < 4; i = i + 1) uart_recv_byte(recv_buf[i]);
        recv_nonce = {recv_buf[0], recv_buf[1], recv_buf[2], recv_buf[3]};
        recv_hash32;
        t_end = $realtime;

        $display("  Round-trip: %0.1f us", (t_end - t_start) / 1000.0);
        $display("  Best nonce: %08x (expected %08x)", recv_nonce, GENESIS_NONCE);
        $display("  Best hash:  %064x", recv_hash);

        if (recv_nonce === GENESIS_NONCE && recv_hash === EXPECTED_HASH) begin
            $display("  PASS ✓");
            pass_cnt = pass_cnt + 1;
        end else begin
            $display("  FAIL ✗");
            fail_cnt = fail_cnt + 1;
        end

        // ── Summary ──────────────────────────────────────────────────────────
        $display("\n─── Results: %0d passed, %0d failed ───", pass_cnt, fail_cnt);
        if (fail_cnt == 0)
            $display("ALL PASS");
        else
            $display("FAILURES DETECTED");
        $finish;
    end

    initial begin
        #200_000_000;
        $display("TIMEOUT at %0.1f ms", $realtime / 1_000_000.0);
        $finish;
    end

    always @(led) begin
        case (led)
            4'b0001: ;
            4'b0010: $display("  [LED] Receiving header...");
            4'b0011: $display("  [LED] Receiving scan request...");
            4'b0100: $display("  [LED] Computing midstate...");
            4'b0110: $display("  [LED] Scanning nonces...");
            4'b1000: $display("  [LED] Sending result...");
        endcase
    end

endmodule
