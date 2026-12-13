import time
from z3 import *

MASK64 = (1 << 64) - 1
IV = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1]
FK = [
    0x243f6a8885a308d3, 0x13198a2e03707344, 0xa4093822299f31d0, 0x082efa98ec4e6c89,
    0x452821e638d01377, 0xbe5466cf34e90c6c, 0xc0ac29b7c97c50dd, 0x3f84d5b5b5470917,
    0x9216d5d98979fb1b, 0xd1310ba698dfb5ac, 0x2ffd72dbd01adfb7, 0xb8e1afed6a267e96,
    0xba7c9045f12c7f99, 0x24a19947b3916cf7, 0x0801f2e2858efc16, 0x636920d871574e69,
    0xa458fea3f4933d7e, 0x0d95748f728eb658, 0x718bcd5882154aee, 0x7b54a41dc25a59b5,
    0x9c30d5392af26013, 0xc5d1b023286085f0, 0xca417918b8db38ef, 0x8e79dcb0603a180e,
    0x6c9e0e8bb01e8a3e, 0xd71577c1bd314b27, 0x78af2fda55605c60, 0xe65525f3aa55ab94,
    0x5748986263e81440, 0x55ca396a2aab10b6, 0xb4cc5c341141e8ce, 0xa15486af7c72e993,
    0xb3ee1411636fbc2a, 0x2ba9c55d741831f6, 0xce5c3e169b87931e, 0xafd6ba336c24cf5c,
    0x7a32538128958677, 0x3b8f48986b4bb9af, 0xc4bfe81b66282193, 0x61d809ccfb21a991,
    0x487cac605dec8032, 0xef845d5de98575b1, 0xdc262302eb651b88, 0x23893e81d396acc5,
    0x0f6d6ff383f44239, 0x2e0b4482a4842004, 0x69c8f04a9e1f9b5e, 0x21c66842f6e96c9a,
    0x670c9c61abd388f0, 0x6a51a0d2d8542f68, 0x960fa728ab5133a3, 0x6eef0b6c137a3be4,
    0xba3bf0507efb2a98, 0xa1f1651d39af0176, 0x66ca593e82430e88, 0x8cee8619456f9fb4,
    0x7d84a5c33b8b5ebe, 0xe06f75d885c12073, 0x401a449f56c16aa6, 0x4ed3aa62363f7706,
    0x1bfedf72429b023d, 0x37d0d724d00a1248, 0xdb0fead349f1c09b, 0x075372c980991b7b
]

def rotr(x, n): return ((x >> n) | (x << (64 - n))) & MASK64
def G(a, b, c, d, x, y):
    a = (a + b + x) & MASK64; d = rotr(d ^ a, 32)
    c = (c + d) & MASK64;     b = rotr(b ^ c, 24)
    a = (a + b + y) & MASK64; d = rotr(d ^ a, 16)
    c = (c + d) & MASK64;     b = rotr(b ^ c, 63)
    return a, b, c, d

def prism_F(w, rounds=16):
    v0, v1, v2, v3 = IV
    for r in range(rounds):
        v0, v1, v2, v3 = G(v0, v1, v2, v3, w[r % 16], FK[r % 64])
    return (v0 ^ v1 ^ v2 ^ v3) & MASK64

def make_header_words(nonce): return [nonce & 0xFFFFFFFF] + [0]*15

# Monte Carlo
def run_monte_carlo():
    print("=== Monte Carlo Avalanche Test ===")
    trials = 10000
    f_a = prism_F(make_header_words(0))
    total_bits = 0
    for i in range(trials):
        total_bits += bin(f_a ^ prism_F(make_header_words(1 << (i % 32)))).count('1')
    print(f"Average bits flipped: {total_bits/trials:.2f} / 64 (Ideal: 32.00)")

# Z3 Solver
def rot_right_z3(x, n): return RotateRight(x, n)
def G_z3(a, b, c, d, x, y):
    a1 = a + b + x; d1 = rot_right_z3(d ^ a1, 32)
    c1 = c + d1; b1 = rot_right_z3(b ^ c1, 24)
    a2 = a1 + b1 + y; d2 = rot_right_z3(d1 ^ a2, 16)
    c2 = c1 + d2; b2 = rot_right_z3(b1 ^ c2, 63)
    return a2, b2, c2, d2

def run_z3():
    print("\n=== Z3 Differential Trail Search ===")
    N = 64
    a, b, c, d = BitVecs('a b c d', N)
    x_in, y_in = BitVecs('x y', N)
    dx, dy = BitVec('dx', N), BitVec('dy', N)
    da, db, dc, dd = BitVecs('da db dc dd', N)
    a1, b1, c1, d1 = G_z3(a, b, c, d, x_in, y_in)
    a2, b2, c2, d2 = G_z3(a ^ da, b ^ db, c ^ dc, d ^ dd, x_in ^ dx, y_in ^ dy)
    
    s = Optimize()
    s.add(dx == BitVecVal(1, N)); s.add(dy == BitVecVal(0, N))
    s.add(a1 ^ a2 == da); s.add(b1 ^ b2 == db); s.add(c1 ^ c2 == dc); s.add(d1 ^ d2 == dd)
    out_diff = da ^ db ^ dc ^ dd
    out_diff_bits = [Extract(i, i, out_diff) for i in range(N)]
    s.minimize(Sum([ZeroExt(32, bit) for bit in out_diff_bits]))
    
    print("Z3 solving (may take 1-3 minutes)...")
    t0 = time.time()
    if s.check() == sat:
        m = s.model()
        total_hw = sum(bin(m.eval(var).as_long()).count('1') for var in [da, db, dc, dd])
        print(f"[+] Solved in {time.time()-t0:.2f}s | Total Hamming Weight: {total_hw} / 256 bits")
    else:
        print("[-] Unsat")

if __name__ == "__main__":
    run_monte_carlo()
    run_z3()