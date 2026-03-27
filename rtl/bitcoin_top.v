/*
 * Copyright (c) 2026
 *
 * Licensed under the MIT License.
 * See LICENSE file in the project root for full license information.
 */

// bitcoin_top.v — Top-level for Bitcoin Miner Demo
// Ports identical to tpu_top.v (same AX301 pin assignments).

`timescale 1ns / 1ps

module bitcoin_top (
    input  wire        CLOCK,   // 50 MHz
    input  wire        RESET,   // active-low push-button (KEY2)
    input  wire        RXD,     // UART from host (PL2303)
    output wire        TXD,     // UART to host
    output wire [3:0]  LED      // status LEDs
);

    // ── Reset synchroniser (2-stage, active-low) ─────────────────────────────
    reg [1:0] rst_sync;
    wire      rst_n = rst_sync[1];
    always @(posedge CLOCK or negedge RESET) begin
        if (!RESET) rst_sync <= 2'b00;
        else        rst_sync <= {rst_sync[0], 1'b1};
    end

    // ── UART ─────────────────────────────────────────────────────────────────
    wire [7:0] rx_data;
    wire       rx_valid;
    wire [7:0] tx_data;
    wire       tx_start;
    wire       tx_busy;

    uart_rx u_rx (
        .clk(CLOCK), .rst_n(rst_n),
        .rx_pin(RXD), .rx_data(rx_data), .rx_valid(rx_valid)
    );

    uart_tx u_tx (
        .clk(CLOCK), .rst_n(rst_n),
        .tx_data(tx_data), .tx_start(tx_start),
        .tx_pin(TXD), .tx_busy(tx_busy)
    );

    // ── SHA-256 core ──────────────────────────────────────────────────────────
    wire        sha_w_load;
    wire [3:0]  sha_w_addr;
    wire [31:0] sha_w_data;
    wire [255:0] sha_iv_in;
    wire        sha_start;
    wire        sha_done;
    wire [255:0] sha_hash_out;

    sha256_core u_sha (
        .clk(CLOCK), .rst_n(rst_n),
        .w_load(sha_w_load), .w_addr(sha_w_addr), .w_data(sha_w_data),
        .iv_in(sha_iv_in),
        .start(sha_start), .done(sha_done),
        .hash_out(sha_hash_out)
    );

    // ── Miner engine ─────────────────────────────────────────────────────────
    wire [3:0] status_led;

    miner_engine u_engine (
        .clk(CLOCK), .rst_n(rst_n),
        .rx_data(rx_data), .rx_valid(rx_valid),
        .tx_data(tx_data), .tx_start(tx_start), .tx_busy(tx_busy),
        .sha_w_load(sha_w_load), .sha_w_addr(sha_w_addr), .sha_w_data(sha_w_data),
        .sha_iv_in(sha_iv_in),
        .sha_start(sha_start), .sha_done(sha_done), .sha_hash_out(sha_hash_out),
        .status_led(status_led)
    );

    assign LED = status_led;

endmodule
