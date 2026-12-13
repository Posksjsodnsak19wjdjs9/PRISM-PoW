import socket
import threading
import json
import time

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

def make_header_words(nonce, job):
    return [nonce & 0xFFFFFFFF, job['version'], job['timestamp'], job['nbits']] + [0]*12

def run_pool_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('127.0.0.1', 3333))
    server.listen(1)
    print("[POOL] Waiting for Miner to connect on port 3333...")
    conn, addr = server.accept()
    print(f"[POOL] Miner connected from {addr}")
    
    job = {"job_id": "job_colab_001", "version": 1, "timestamp": int(time.time()), "nbits": 0x1d00ffff, "target_bits": 18}
    conn.sendall(json.dumps({"method": "mining.notify", "params": job}).encode() + b'\n')
    print(f"[POOL] Sent job to Miner: Find a Nonce that yields {job['target_bits']} leading zero bits")
    
    data = conn.recv(1024).decode()
    if data:
        result = json.loads(data)
        print(f"[POOL] Received Share! -> {result['method']} | Nonce: {result['params']['nonce']} | F: {result['params']['F_hash']:016x}")
        w = make_header_words(result['params']['nonce'], job)
        f_check = prism_F(w)
        if f_check == result['params']['F_hash'] and (f_check >> (64 - job['target_bits'])) == 0:
            print("[POOL] ✅ Share verified successfully! (Valid Share)")
        else:
            print("[POOL] ❌ Invalid Share")
    conn.close()

def run_miner_client():
    time.sleep(1)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(('127.0.0.1', 3333))
    
    data = client.recv(1024).decode()
    job = json.loads(data)['params']
    print(f"[MINER] Received job: Job ID {job['job_id']} (Target {job['target_bits']} bits)")
    
    print("[MINER] Started mining...")
    t0 = time.time()
    nonce = 0
    while True:
        w = make_header_words(nonce, job)
        f = prism_F(w)
        if (f >> (64 - job['target_bits'])) == 0:
            print(f"[MINER] 🎉 Found it! Nonce: {nonce} (Time: {time.time()-t0:.2f}s)")
            client.sendall(json.dumps({"method": "mining.submit", "params": {"nonce": nonce, "F_hash": f}}).encode())
            break
        nonce += 1
    client.close()

if __name__ == "__main__":
    print("=== Stratum Protocol Simulation ===")
    t_pool = threading.Thread(target=run_pool_server)
    t_miner = threading.Thread(target=run_miner_client)
    t_pool.start()
    t_miner.start()
    t_pool.join()
    t_miner.join()
    print("=== Simulation Finished ===")