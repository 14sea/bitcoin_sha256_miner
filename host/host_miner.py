#!/usr/bin/env python3
#
# Copyright (c) 2026
#
# Licensed under the MIT License.
# See LICENSE file in the project root for full license information.
#

"""
host_miner.py — Bitcoin Miner Demo host script

Commands:
  --genesis          HASH_ONCE: hash genesis block, verify result
  --hash FILE        HASH_ONCE: hash an 80-byte header file
  --scan             HASH_SCAN: scan nonces, find best PoW hash
  --nonce-start N    starting nonce for scan (default: 0)
  --nonce-count N    number of nonces to scan (default: 1000)
  --verify           cross-check each result against Python hashlib

Usage:
  python host_miner.py --genesis --verify --port /dev/ttyUSB0
  python host_miner.py --scan --nonce-start 0x1dac2b7a --nonce-count 10 --verify
"""
import argparse
import hashlib
import serial
import struct
import sys
import time

SYNC          = bytes([0xAA, 0x55])
CMD_HASH_ONCE = 0x01
CMD_HASH_SCAN = 0x02

# Genesis block header (80 bytes)
GENESIS_HEADER = bytes.fromhex(
    '01000000'
    '0000000000000000000000000000000000000000000000000000000000000000'
    '3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a'
    '29ab5f49'
    'ffff001d'
    '1dac2b7c'
)


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


class FPGAMiner:
    def __init__(self, port, baud=115200, timeout=60):
        self.ser = serial.Serial(port, baud, timeout=timeout)
        time.sleep(1.0)
        self.ser.reset_input_buffer()

    def hash_once(self, header: bytes) -> bytes:
        """CMD 0x01: send 80-byte header, receive 32-byte SHA256d (big-endian)."""
        assert len(header) == 80
        self.ser.write(SYNC + bytes([CMD_HASH_ONCE]) + header)
        result = self.ser.read(32)
        if len(result) != 32:
            raise TimeoutError(f"Expected 32 bytes, got {len(result)}")
        return result

    def hash_scan(self, header76: bytes, nonce_start: int, nonce_count: int):
        """
        CMD 0x02: scan nonces, return (best_nonce, best_hash).
        header76: first 76 bytes of the header (without nonce).
        Returns (nonce: int, hash: bytes).
        """
        assert len(header76) == 76
        payload = (SYNC
                   + bytes([CMD_HASH_SCAN])
                   + header76
                   + struct.pack('>I', nonce_start)
                   + struct.pack('>I', nonce_count))
        self.ser.write(payload)
        result = self.ser.read(36)
        if len(result) != 36:
            raise TimeoutError(f"Expected 36 bytes, got {len(result)}")
        nonce = struct.unpack('>I', result[0:4])[0]
        hash_ = result[4:36]
        return nonce, hash_

    def close(self):
        self.ser.close()


def main():
    p = argparse.ArgumentParser(description='Bitcoin Miner Demo — host script')
    p.add_argument('--port',        default='/dev/ttyUSB0')
    p.add_argument('--baud',        type=int, default=115200)
    p.add_argument('--genesis',     action='store_true', help='HASH_ONCE on genesis block')
    p.add_argument('--hash',        metavar='FILE', help='HASH_ONCE on 80-byte binary file')
    p.add_argument('--scan',        action='store_true', help='HASH_SCAN nonce range')
    p.add_argument('--nonce-start', default='0x1dac2b7a',
                   help='Nonce start for --scan (default: 0x1dac2b7a)')
    p.add_argument('--nonce-count', type=int, default=1000,
                   help='Number of nonces for --scan (default: 1000)')
    p.add_argument('--verify',      action='store_true', help='Verify with Python hashlib')
    args = p.parse_args()

    if not args.genesis and not args.hash and not args.scan:
        p.print_help()
        sys.exit(1)

    nonce_start = int(args.nonce_start, 0)

    print(f'Connecting to FPGA on {args.port} @ {args.baud} baud...')
    fpga = FPGAMiner(args.port, args.baud)
    print('  Connected (UART buffer drained).\n')

    all_ok = True

    # ── HASH_ONCE jobs ───────────────────────────────────────────────────────
    ho_jobs = []
    if args.genesis:
        ho_jobs.append(('genesis', GENESIS_HEADER))
    if args.hash:
        with open(args.hash, 'rb') as f:
            hdr = f.read()
        if len(hdr) != 80:
            print(f'ERROR: {args.hash} is {len(hdr)} bytes, expected 80', file=sys.stderr)
            sys.exit(1)
        ho_jobs.append((args.hash, hdr))

    for name, header in ho_jobs:
        print(f'[HASH_ONCE] {name}')
        t0 = time.perf_counter()
        try:
            result = fpga.hash_once(header)
        except TimeoutError as e:
            print(f'  ERROR: {e}'); all_ok = False; continue
        elapsed = time.perf_counter() - t0

        print(f'  FPGA result (internal): {result.hex()}')
        print(f'  Display (reversed):     {result[::-1].hex()}')
        print(f'  Time: {elapsed*1000:.1f} ms')

        if args.verify:
            expected = sha256d(header)
            if result == expected:
                print('  Verify: MATCH ✓')
            else:
                print(f'  Verify: MISMATCH ✗  expected: {expected.hex()}')
                all_ok = False

        if name == 'genesis':
            display = result[::-1].hex()
            known   = '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f'
            status  = 'CORRECT' if display == known else 'WRONG'
            print(f'  Genesis check: {status} (matches block #0)' if display == known
                  else f'  Genesis check: {status}  expected: {known}')
            if display != known:
                all_ok = False
        print()

    # ── HASH_SCAN ────────────────────────────────────────────────────────────
    if args.scan:
        header76 = GENESIS_HEADER[:76]
        print(f'[HASH_SCAN] genesis header, nonce_start=0x{nonce_start:08x}, '
              f'count={args.nonce_count}')
        t0 = time.perf_counter()
        try:
            best_nonce, best_hash = fpga.hash_scan(header76, nonce_start, args.nonce_count)
        except TimeoutError as e:
            print(f'  ERROR: {e}'); all_ok = False
        else:
            elapsed = time.perf_counter() - t0
            khs = args.nonce_count / elapsed / 1000

            print(f'  Best nonce:  0x{best_nonce:08x}')
            print(f'  Best hash:   {best_hash.hex()}')
            print(f'  Display:     {best_hash[::-1].hex()}')
            print(f'  Time: {elapsed*1000:.1f} ms  ({khs:.1f} kH/s)')

            if args.verify:
                # Reconstruct full header with best nonce as W[3] big-endian bytes
                full_hdr = header76 + struct.pack('>I', best_nonce)
                expected = sha256d(full_hdr)
                if best_hash == expected:
                    print('  Verify: MATCH ✓')
                else:
                    print(f'  Verify: MISMATCH ✗  expected: {expected.hex()}')
                    all_ok = False

                # Check if best nonce is indeed the best in range
                best_py = None
                best_py_nonce = None
                for n in range(nonce_start, nonce_start + args.nonce_count):
                    h = sha256d(header76 + struct.pack('>I', n))
                    if best_py is None or h < best_py:
                        best_py = h
                        best_py_nonce = n
                if best_nonce == best_py_nonce:
                    print(f'  Best nonce check: CORRECT ✓ '
                          f'(0x{best_py_nonce:08x} is truly the lowest hash in range)')
                else:
                    print(f'  Best nonce check: WRONG ✗  '
                          f'Python says 0x{best_py_nonce:08x} is best')
                    all_ok = False
        print()

    fpga.close()
    sys.exit(0 if all_ok else 1)


if __name__ == '__main__':
    main()
