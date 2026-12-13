#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <math.h>
#include <openssl/sha.h>

#define ROTR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define ITERATIONS 5000000ULL
#define REPEATS 5

static const uint64_t IV[4] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL
};

static const uint64_t FK[64] = {
    0x243f6a8885a308d3ULL, 0x13198a2e03707344ULL, 0xa4093822299f31d0ULL, 0x082efa98ec4e6c89ULL,
    0x452821e638d01377ULL, 0xbe5466cf34e90c6cULL, 0xc0ac29b7c97c50ddULL, 0x3f84d5b5b5470917ULL,
    0x9216d5d98979fb1bULL, 0xd1310ba698dfb5acULL, 0x2ffd72dbd01adfb7ULL, 0xb8e1afed6a267e96ULL,
    0xba7c9045f12c7f99ULL, 0x24a19947b3916cf7ULL, 0x0801f2e2858efc16ULL, 0x636920d871574e69ULL,
    0xa458fea3f4933d7eULL, 0x0d95748f728eb658ULL, 0x718bcd5882154aeeULL, 0x7b54a41dc25a59b5ULL,
    0x9c30d5392af26013ULL, 0xc5d1b023286085f0ULL, 0xca417918b8db38efULL, 0x8e79dcb0603a180eULL,
    0x6c9e0e8bb01e8a3eULL, 0xd71577c1bd314b27ULL, 0x78af2fda55605c60ULL, 0xe65525f3aa55ab94ULL,
    0x5748986263e81440ULL, 0x55ca396a2aab10b6ULL, 0xb4cc5c341141e8ceULL, 0xa15486af7c72e993ULL,
    0xb3ee1411636fbc2aULL, 0x2ba9c55d741831f6ULL, 0xce5c3e169b87931eULL, 0xafd6ba336c24cf5cULL,
    0x7a32538128958677ULL, 0x3b8f48986b4bb9afULL, 0xc4bfe81b66282193ULL, 0x61d809ccfb21a991ULL,
    0x487cac605dec8032ULL, 0xef845d5de98575b1ULL, 0xdc262302eb651b88ULL, 0x23893e81d396acc5ULL,
    0x0f6d6ff383f44239ULL, 0x2e0b4482a4842004ULL, 0x69c8f04a9e1f9b5eULL, 0x21c66842f6e96c9aULL,
    0x670c9c61abd388f0ULL, 0x6a51a0d2d8542f68ULL, 0x960fa728ab5133a3ULL, 0x6eef0b6c137a3be4ULL,
    0xba3bf0507efb2a98ULL, 0xa1f1651d39af0176ULL, 0x66ca593e82430e88ULL, 0x8cee8619456f9fb4ULL,
    0x7d84a5c33b8b5ebeULL, 0xe06f75d885c12073ULL, 0x401a449f56c16aa6ULL, 0x4ed3aa62363f7706ULL,
    0x1bfedf72429b023dULL, 0x37d0d724d00a1248ULL, 0xdb0fead349f1c09bULL, 0x075372c980991b7bULL
};

#define G(a, b, c, d, x, y) do { \
    (a) = (a) + (b) + (x); (d) = ROTR64((d) ^ (a), 32); \
    (c) = (c) + (d); (b) = ROTR64((b) ^ (c), 24); \
    (a) = (a) + (b) + (y); (d) = ROTR64((d) ^ (a), 16); \
    (c) = (c) + (d); (b) = ROTR64((b) ^ (c), 63); \
} while(0)

static inline uint64_t prism_F(const uint64_t *w, int rounds) {
    uint64_t v0 = IV[0], v1 = IV[1], v2 = IV[2], v3 = IV[3];
    for (int r = 0; r < rounds; r++) G(v0, v1, v2, v3, w[r % 16], FK[r % 64]);
    return v0 ^ v1 ^ v2 ^ v3;
}

double calc_mean(double *arr, int n) { double sum = 0; for(int i=0; i<n; i++) sum += arr[i]; return sum/n; }
double calc_sd(double *arr, int n) {
    double mean = calc_mean(arr, n), sum = 0;
    for(int i=0; i<n; i++) sum += (arr[i]-mean)*(arr[i]-mean);
    return sqrt(sum/n);
}

int main() {
    uint64_t header[16] = {0};
    volatile uint64_t sink = 0;
    struct timespec t_start, t_end;
    double times_prism[REPEATS], times_sha[REPEATS], elapsed;

    printf("=== Colab Fair Benchmark (Mean +/- SD) ===\n\n");

    for (int run = 0; run < REPEATS; run++) {
        clock_gettime(CLOCK_MONOTONIC, &t_start);
        for (uint64_t i = 0; i < ITERATIONS; i++) { header[0] = i; sink += prism_F(header, 16); }
        clock_gettime(CLOCK_MONOTONIC, &t_end);
        elapsed = (t_end.tv_sec - t_start.tv_sec) + (t_end.tv_nsec - t_start.tv_nsec) / 1e9;
        times_prism[run] = (ITERATIONS / elapsed) / 1e6;
    }
    printf("PRISM-16 : %6.2f +/- %5.2f MH/s\n", calc_mean(times_prism, REPEATS), calc_sd(times_prism, REPEATS));

    uint8_t hash[32];
    uint8_t *hdr_bytes = (uint8_t*)header;
    for (int run = 0; run < REPEATS; run++) {
        clock_gettime(CLOCK_MONOTONIC, &t_start);
        for (uint64_t i = 0; i < ITERATIONS; i++) {
            header[0] = i;
            SHA256(hdr_bytes, 128, hash);
            SHA256(hash, 32, hash);
            sink += hash[0];
        }
        clock_gettime(CLOCK_MONOTONIC, &t_end);
        elapsed = (t_end.tv_sec - t_start.tv_sec) + (t_end.tv_nsec - t_start.tv_nsec) / 1e9;
        times_sha[run] = (ITERATIONS / elapsed) / 1e6;
    }
    printf("SHA-256d : %6.2f +/- %5.2f MH/s (OpenSSL)\n", calc_mean(times_sha, REPEATS), calc_sd(times_sha, REPEATS));
    return 0;
}