// tb_sha256_core.v — Unit testbench for sha256_core.v
//
// Tests:
//   1. SHA256("abc")         — single-block NIST vector
//   2. SHA256("")            — empty message
//   3. SHA256d(genesis)      — Bitcoin genesis block double-hash
//      (drives three compressions: block1, block2, sha2)
//
// Run:
//   iverilog -o tb_sha256 tb_sha256_core.v ../rtl/sha256_core.v
//   vvp tb_sha256

`timescale 1ns / 1ps

module tb_sha256_core;

    // ── DUT signals ──────────────────────────────────────────────────────────
    reg         clk, rst_n;
    reg         w_load;
    reg  [3:0]  w_addr;
    reg  [31:0] w_data;
    reg  [255:0] iv_in;
    reg         start;
    wire        done;
    wire [255:0] hash_out;

    sha256_core dut (
        .clk(clk), .rst_n(rst_n),
        .w_load(w_load), .w_addr(w_addr), .w_data(w_data),
        .iv_in(iv_in),
        .start(start), .done(done), .hash_out(hash_out)
    );

    // 50 MHz clock
    initial clk = 0;
    always #10 clk = ~clk;

    // ── SHA-256 IV ───────────────────────────────────────────────────────────
    localparam [255:0] SHA256_IV =
        {32'h6a09e667, 32'hbb67ae85, 32'h3c6ef372, 32'ha54ff53a,
         32'h510e527f, 32'h9b05688c, 32'h1f83d9ab, 32'h5be0cd19};

    // ── Pass/fail counter ────────────────────────────────────────────────────
    integer pass_cnt, fail_cnt;

    // ── Helper: load 16 W words and start compression ────────────────────────
    task run_block;
        input [511:0] block;    // W[0..15] packed, W[0] in [511:480]
        input [255:0] iv;
        integer j;
        begin
            @(posedge clk); #1;
            for (j = 0; j < 16; j = j + 1) begin
                w_load <= 1'b1;
                w_addr <= j[3:0];
                w_data <= block[511 - j*32 -: 32];
                if (j == 15) begin
                    iv_in  <= iv;
                    start  <= 1'b1;
                end
                @(posedge clk); #1;
            end
            w_load <= 1'b0;
            start  <= 1'b0;
            // Wait for done (66 cycles after start)
            @(posedge done);
            @(posedge clk); #1;  // capture on cycle after done
        end
    endtask

    // ── Helper: check and print result ───────────────────────────────────────
    task check;
        input [255:0] expected;
        input [127:0] label;    // up to 16 ASCII chars
        begin
            if (hash_out === expected) begin
                $display("PASS  %0s", label);
                pass_cnt = pass_cnt + 1;
            end else begin
                $display("FAIL  %0s", label);
                $display("      got      = %064x", hash_out);
                $display("      expected = %064x", expected);
                fail_cnt = fail_cnt + 1;
            end
        end
    endtask

    // ── Compute SHA256("abc") block ──────────────────────────────────────────
    // "abc" = 0x61 0x62 0x63 → pad to 512 bits
    // W[0]  = 0x61626380  ('a','b','c',0x80)
    // W[1..13] = 0
    // W[14] = 0
    // W[15] = 0x00000018  (24 bits = length of "abc" in bits)
    localparam [511:0] ABC_BLOCK =
        {32'h61626380,
         32'h00000000, 32'h00000000, 32'h00000000,
         32'h00000000, 32'h00000000, 32'h00000000,
         32'h00000000, 32'h00000000, 32'h00000000,
         32'h00000000, 32'h00000000, 32'h00000000,
         32'h00000000,
         32'h00000000,
         32'h00000018};

    // SHA256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    // (verified: OpenSSL, Python hashlib, sha256sum all agree on this value)
    localparam [255:0] ABC_EXPECTED =
        256'hba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad;

    // ── Compute SHA256("") block ─────────────────────────────────────────────
    // Empty message → W[0]=0x80000000, W[1..14]=0, W[15]=0
    localparam [511:0] EMPTY_BLOCK =
        {32'h80000000,
         32'h00000000, 32'h00000000, 32'h00000000,
         32'h00000000, 32'h00000000, 32'h00000000,
         32'h00000000, 32'h00000000, 32'h00000000,
         32'h00000000, 32'h00000000, 32'h00000000,
         32'h00000000,
         32'h00000000,
         32'h00000000};

    // SHA256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    localparam [255:0] EMPTY_EXPECTED =
        256'he3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855;

    // ── Genesis block (80 bytes) — three compressions ─────────────────────────
    //
    // Header (80 bytes):
    //   01000000                                    version
    //   0000000000000000000000000000000000000000
    //   000000000000000000000000                    prev_hash (32 zero bytes)
    //   3ba3edfd7a7b12b27ac72c3e67768f61
    //   7fc81bc3888a51323a9fb8aa4b1e5e4a            merkle_root (32 bytes)
    //   29ab5f49                                    time
    //   ffff001d                                    bits
    //   1dac2b7c                                    nonce
    //
    // Block1 = header[0..63] (16 words, big-endian packed):
    localparam [511:0] GEN_BLOCK1 =
        {32'h01000000,                  // W[0]  version
         32'h00000000, 32'h00000000,    // W[1,2]
         32'h00000000, 32'h00000000,    // W[3,4]
         32'h00000000, 32'h00000000,    // W[5,6]
         32'h00000000, 32'h00000000,    // W[7,8]  ← end of prev_hash
         32'h3ba3edfd,                  // W[9]   merkle_root[0..3]
         32'h7a7b12b2,                  // W[10]
         32'h7ac72c3e,                  // W[11]
         32'h67768f61,                  // W[12]
         32'h7fc81bc3,                  // W[13]
         32'h888a5132,                  // W[14]
         32'h3a9fb8aa};                 // W[15]

    // Block2 = header[64..79] + padding (640-bit message):
    //   header[64..79] = 4b1e5e4a 29ab5f49 ffff001d 1dac2b7c
    //   padding: 0x80000000, zeros, 0x00000280 (=640)
    localparam [511:0] GEN_BLOCK2 =
        {32'h4b1e5e4a,                  // W[0]  merkle_root[28..31]
         32'h29ab5f49,                  // W[1]  time
         32'hffff001d,                  // W[2]  bits
         32'h1dac2b7c,                  // W[3]  nonce
         32'h80000000,                  // W[4]  padding
         32'h00000000, 32'h00000000,    // W[5,6]
         32'h00000000, 32'h00000000,    // W[7,8]
         32'h00000000, 32'h00000000,    // W[9,10]
         32'h00000000, 32'h00000000,    // W[11,12]
         32'h00000000,                  // W[13]
         32'h00000000,                  // W[14]
         32'h00000280};                 // W[15] length=640 bits

    // Midstate after block1 (from verify_sha256.py --genesis):
    localparam [255:0] GEN_MIDSTATE =
        256'hbc909a336358bff090ccac7d1e59caa8c3c8d8e94f0103c896b187364719f91b;

    // hash1 = SHA256(header) — after compressing block2 with midstate:
    localparam [255:0] GEN_HASH1 =
        256'haf42031e805ff493a07341e2f74ff58149d22ab9ba19f61343e2c86c71c5d66d;

    // SHA2 block = hash1 + padding (256-bit message):
    // W[0..7] = hash1 words, W[8]=0x80000000, W[15]=0x00000100 (=256)
    // (will be constructed inline in the test)

    // Final SHA256d = 6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000
    localparam [255:0] GEN_FINAL =
        256'h6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000;

    // ── Test sequence ─────────────────────────────────────────────────────────
    reg [255:0] midstate_got, hash1_got;
    reg [511:0] sha2_block;

    initial begin
        pass_cnt = 0;
        fail_cnt = 0;

        // Reset
        rst_n  = 0; w_load = 0; start = 0;
        iv_in  = SHA256_IV;
        #100; rst_n = 1; #20;

        // ── Test 1: SHA256("abc") ──────────────────────────────────────────
        run_block(ABC_BLOCK, SHA256_IV);
        check(ABC_EXPECTED, "SHA256(abc)");

        // ── Test 2: SHA256("") ────────────────────────────────────────────
        run_block(EMPTY_BLOCK, SHA256_IV);
        check(EMPTY_EXPECTED, "SHA256(empty)");

        // ── Test 3a: Genesis block1 → midstate ────────────────────────────
        run_block(GEN_BLOCK1, SHA256_IV);
        midstate_got = hash_out;
        check(GEN_MIDSTATE, "genesis block1 midstate");

        // ── Test 3b: Genesis block2 + midstate → hash1 ───────────────────
        run_block(GEN_BLOCK2, midstate_got);
        hash1_got = hash_out;
        check(GEN_HASH1, "genesis SHA256(header)");

        // ── Test 3c: SHA2 block (hash1 + padding) → final SHA256d ─────────
        // Build SHA2 block inline
        sha2_block = {
            hash1_got[255:224],   // W[0]
            hash1_got[223:192],   // W[1]
            hash1_got[191:160],   // W[2]
            hash1_got[159:128],   // W[3]
            hash1_got[127: 96],   // W[4]
            hash1_got[ 95: 64],   // W[5]
            hash1_got[ 63: 32],   // W[6]
            hash1_got[ 31:  0],   // W[7]
            32'h80000000,         // W[8]  padding
            32'h00000000,         // W[9]
            32'h00000000,         // W[10]
            32'h00000000,         // W[11]
            32'h00000000,         // W[12]
            32'h00000000,         // W[13]
            32'h00000000,         // W[14]
            32'h00000100          // W[15] length=256 bits
        };
        run_block(sha2_block, SHA256_IV);
        check(GEN_FINAL, "genesis SHA256d (final)");

        // ── Summary ───────────────────────────────────────────────────────
        $display("\n─── Results: %0d passed, %0d failed ───", pass_cnt, fail_cnt);
        if (fail_cnt == 0)
            $display("ALL PASS — sha256_core.v is correct");
        else
            $display("FAILURES DETECTED — check sha256_core.v");

        $finish;
    end

    // Timeout guard
    initial begin
        #5_000_000;
        $display("TIMEOUT — simulation exceeded 5 ms");
        $finish;
    end

endmodule
