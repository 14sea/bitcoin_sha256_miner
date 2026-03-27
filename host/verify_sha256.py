#!/usr/bin/env python3
#
# Copyright (c) 2026
#
# Licensed under the MIT License.
# See LICENSE file in the project root for full license information.
#

"""
Pure Python SHA-256 reference implementation.

Educational: mirrors sha256_core.v exactly — same round order, same ring buffer
logic, same IV. Use this to generate test vectors and verify FPGA output.

Usage:
    python verify_sha256.py            # run self-tests
    python verify_sha256.py --genesis  # print genesis block SHA256d
"""
import struct
import sys

# ── Constants ─────────────────────────────────────────────────────────────────

SHA256_IV = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

M32 = 0xFFFFFFFF

# ── SHA-256 primitives ────────────────────────────────────────────────────────

def rotr(x, n):    return ((x >> n) | (x << (32 - n))) & M32
def ch(e, f, g):   return ((e & f) ^ ((~e) & g)) & M32
def maj(a, b, c):  return ((a & b) ^ (a & c) ^ (b & c)) & M32
def sigma0(x):     return rotr(x,  2) ^ rotr(x, 13) ^ rotr(x, 22)
def sigma1(x):     return rotr(x,  6) ^ rotr(x, 11) ^ rotr(x, 25)
def lsigma0(x):    return rotr(x,  7) ^ rotr(x, 18) ^ (x >>  3)
def lsigma1(x):    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)

# ── Core block compression ────────────────────────────────────────────────────

def sha256_compress(block_words, iv):
    """
    Compress one 512-bit block.
    block_words : list of 16 uint32 (big-endian words)
    iv          : list of 8 uint32  (H0..H7)
    Returns     : list of 8 uint32  (iv + compressed, i.e. new chain value)

    Mirrors sha256_core.v ring-buffer logic exactly:
      - W[0..15] initialised from block_words
      - rounds 16..63: W[t%16] = σ1(W[(t-2)%16]) + W[(t-7)%16]
                               + σ0(W[(t-15)%16]) + W[(t-16)%16]
    """
    W = list(block_words)   # 16-entry ring buffer
    a, b, c, d, e, f, g, h = iv

    for t in range(64):
        idx   = t & 0xF
        idx1  = (idx + 1)  & 0xF
        idx9  = (idx + 9)  & 0xF
        idx14 = (idx + 14) & 0xF

        if t >= 16:
            new_w  = (lsigma1(W[idx14]) + W[idx9] + lsigma0(W[idx1]) + W[idx]) & M32
            W[idx] = new_w
            w_t    = new_w
        else:
            w_t    = W[idx]

        T1 = (h + sigma1(e) + ch(e, f, g) + K[t] + w_t) & M32
        T2 = (sigma0(a) + maj(a, b, c)) & M32
        h, g, f = g, f, e
        e = (d + T1) & M32
        d, c, b = c, b, a
        a = (T1 + T2) & M32

    return [(iv[i] + x) & M32
            for i, x in enumerate([a, b, c, d, e, f, g, h])]

# ── Padding ───────────────────────────────────────────────────────────────────

def sha256_blocks(msg: bytes):
    """Pad msg and return list of blocks, each a list of 16 uint32."""
    length = len(msg)
    msg = bytearray(msg)
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0x00)
    msg += struct.pack('>Q', length * 8)
    blocks = []
    for i in range(0, len(msg), 64):
        blocks.append(list(struct.unpack('>16I', msg[i:i+64])))
    return blocks

# ── Public API ────────────────────────────────────────────────────────────────

def sha256(msg: bytes) -> bytes:
    """Standard SHA-256."""
    h = list(SHA256_IV)
    for block in sha256_blocks(msg):
        h = sha256_compress(block, h)
    return struct.pack('>8I', *h)

def sha256d(msg: bytes) -> bytes:
    """Bitcoin double-SHA-256: SHA256(SHA256(msg))."""
    return sha256(sha256(msg))

def block_words_for_header(header: bytes):
    """
    Return (block1_words, block2_words) for an 80-byte Bitcoin header.
    block1 = header[0..63]   (complete block)
    block2 = header[64..79] + SHA-256 padding for 640-bit message
    """
    assert len(header) == 80
    block1 = list(struct.unpack('>16I', header[:64]))
    # Block 2: 16 data bytes + padding
    b2 = bytearray(header[64:])   # 16 bytes
    b2.append(0x80)
    b2 += b'\x00' * 39            # pad to 56 mod 64
    b2 += struct.pack('>Q', 640)  # 80 * 8 = 640 bits
    assert len(b2) == 64
    block2 = list(struct.unpack('>16I', bytes(b2)))
    return block1, block2

def sha256d_header(header: bytes) -> bytes:
    """
    SHA256d of a Bitcoin header using the two-block split.
    Useful for verifying miner_engine's midstate approach.
    """
    assert len(header) == 80
    block1, block2 = block_words_for_header(header)

    # SHA256: block1 + block2
    h = sha256_compress(block1, SHA256_IV)      # midstate
    h = sha256_compress(block2, h)              # SHA256(header)
    hash1 = list(struct.unpack('>8I', struct.pack('>8I', *h)))

    # SHA256 of hash1 (32 bytes → 1 block)
    b3 = bytearray(struct.pack('>8I', *hash1))
    b3.append(0x80)
    b3 += b'\x00' * 23
    b3 += struct.pack('>Q', 256)   # 32 * 8 = 256 bits
    assert len(b3) == 64
    block3 = list(struct.unpack('>16I', bytes(b3)))

    h2 = sha256_compress(block3, SHA256_IV)
    return struct.pack('>8I', *h2)

# ── Genesis block ─────────────────────────────────────────────────────────────

GENESIS_HEADER = bytes.fromhex(
    '01000000'                                          # version
    '0000000000000000000000000000000000000000'          # prev_hash (20 of 32)
    '000000000000000000000000'                          # prev_hash (12 of 32)
    '3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3'
    '888a51323a9fb8aa4b1e5e4a'                          # merkle_root (32)
    '29ab5f49'                                          # time
    'ffff001d'                                          # bits
    '1dac2b7c'                                          # nonce
)
# SHA256d(GENESIS_HEADER) internal = 6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000
# Displayed (reversed):              000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f

# ── Self-tests ────────────────────────────────────────────────────────────────

def _test():
    import hashlib
    ok = True

    # Test 1: SHA256("abc")
    got = sha256(b'abc')
    exp = hashlib.sha256(b'abc').digest()
    if got == exp:
        print('PASS  SHA256("abc")')
    else:
        print(f'FAIL  SHA256("abc")\n  got={got.hex()}\n  exp={exp.hex()}')
        ok = False

    # Test 2: SHA256("")
    got = sha256(b'')
    exp = hashlib.sha256(b'').digest()
    if got == exp:
        print('PASS  SHA256("")')
    else:
        print(f'FAIL  SHA256("")\n  got={got.hex()}\n  exp={exp.hex()}')
        ok = False

    # Test 3: SHA256d(genesis)
    got = sha256d(GENESIS_HEADER)
    exp = hashlib.sha256(hashlib.sha256(GENESIS_HEADER).digest()).digest()
    if got == exp:
        print('PASS  SHA256d(genesis_header)')
        print(f'      internal: {got.hex()}')
        print(f'      display:  {got[::-1].hex()}')
    else:
        print(f'FAIL  SHA256d(genesis_header)\n  got={got.hex()}\n  exp={exp.hex()}')
        ok = False

    # Test 4: sha256d_header vs sha256d (two-block-split path)
    got2 = sha256d_header(GENESIS_HEADER)
    if got2 == exp:
        print('PASS  sha256d_header (midstate path)')
    else:
        print(f'FAIL  sha256d_header\n  got={got2.hex()}\n  exp={exp.hex()}')
        ok = False

    # Test 5: NIST vector — SHA256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
    msg = b'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'
    got = sha256(msg)
    exp = hashlib.sha256(msg).digest()
    if got == exp:
        print('PASS  SHA256(448-bit NIST vector)')
    else:
        print(f'FAIL  SHA256(NIST)\n  got={got.hex()}\n  exp={exp.hex()}')
        ok = False

    return ok

def _print_genesis_vectors():
    """Print intermediate values for tb_sha256_core.v verification."""
    import hashlib

    print('\n─── Genesis block SHA256d intermediate values ───')
    block1, block2 = block_words_for_header(GENESIS_HEADER)

    midstate = sha256_compress(block1, SHA256_IV)
    print('Block1 W[0..15]:')
    for i, w in enumerate(block1):
        print(f'  W[{i:2d}] = 0x{w:08x}')
    print(f'Midstate (after block1):')
    for i, h in enumerate(midstate):
        print(f'  H[{i}] = 0x{h:08x}')

    hash1 = sha256_compress(block2, midstate)
    print(f'\nBlock2 W[0..15]:')
    for i, w in enumerate(block2):
        print(f'  W[{i:2d}] = 0x{w:08x}')
    print(f'hash1 = SHA256(header):')
    for i, h in enumerate(hash1):
        print(f'  H[{i}] = 0x{h:08x}')

    final = sha256d_header(GENESIS_HEADER)
    print(f'\nFinal SHA256d (internal big-endian): {final.hex()}')
    print(f'Final SHA256d (display, reversed):   {final[::-1].hex()}')


if __name__ == '__main__':
    if '--genesis' in sys.argv:
        _print_genesis_vectors()
    else:
        ok = _test()
        sys.exit(0 if ok else 1)
