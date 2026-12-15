// CPU reference: Keccak-f[1600] and Keccak-256 (Ethereum's keccak256: rate 136, padding 0x01 ... 0x80,
// not SHA3-256's 0x06), plus the plan's query proof of work (risc0-full-plan.md §3.1, R1.1 "Proof of
// work"):
//
//   h = keccak256(0x04 || s || BE64(n)),  n = hi * 2^32 + lo,  hi < P and lo < P (P = 2013265921)
//   valid when the first `bits` bits of h (MSB first, from byte 0) are zero.
//
// Straightforward byte-oriented code, written for clarity, not speed. Shared by the CUDA and SYCL
// harnesses; every nonce a GPU reports is re-checked with pow_hash_ok() below.
#pragma once
#include <stdint.h>
#include <string.h>

#define BABYBEAR_P 2013265921u

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

// Rotation offsets r[x][y] indexed by lane x + 5y.
static const int KECCAK_ROT[25] = {0,  1,  62, 28, 27, 36, 44, 6,  55, 20, 3,  10, 43,
                                   25, 39, 41, 45, 15, 21, 8,  18, 2,  61, 56, 14};

static inline uint64_t ref_rotl64(uint64_t x, int n) {
  return n == 0 ? x : (x << n) | (x >> (64 - n));
}

static void ref_keccakf(uint64_t a[25]) {
  for (int round = 0; round < 24; round++) {
    uint64_t c[5], d[5], b[25];
    for (int x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    for (int x = 0; x < 5; x++) d[x] = c[(x + 4) % 5] ^ ref_rotl64(c[(x + 1) % 5], 1);
    for (int i = 0; i < 25; i++) a[i] ^= d[i % 5];
    // rho + pi: B[y, 2x+3y] = rot(A[x, y], r[x, y])
    for (int x = 0; x < 5; x++)
      for (int y = 0; y < 5; y++)
        b[y + 5 * ((2 * x + 3 * y) % 5)] = ref_rotl64(a[x + 5 * y], KECCAK_ROT[x + 5 * y]);
    for (int x = 0; x < 5; x++)
      for (int y = 0; y < 5; y++)
        a[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
    a[0] ^= KECCAK_RC[round];
  }
}

// keccak256(msg) -> out[32]. Any length.
static void ref_keccak256(const uint8_t *msg, size_t len, uint8_t out[32]) {
  const size_t rate = 136;
  uint64_t a[25];
  memset(a, 0, sizeof a);
  uint8_t block[136];
  for (;;) {
    size_t take = len < rate ? len : rate;
    memset(block, 0, rate);
    memcpy(block, msg, take);
    int last = take < rate;
    if (last) {
      block[take] ^= 0x01;
      block[rate - 1] ^= 0x80;
    }
    for (size_t i = 0; i < rate / 8; i++) {
      uint64_t w = 0;
      for (int j = 7; j >= 0; j--) w = (w << 8) | block[8 * i + j];
      a[i] ^= w;
    }
    ref_keccakf(a);
    if (last) break;
    msg += take;
    len -= take;
    if (len == 0) {  // message was a multiple of the rate: one more all-padding block
      memset(block, 0, rate);
      block[0] = 0x01;
      block[rate - 1] ^= 0x80;
      for (size_t i = 0; i < rate / 8; i++) {
        uint64_t w = 0;
        for (int j = 7; j >= 0; j--) w = (w << 8) | block[8 * i + j];
        a[i] ^= w;
      }
      ref_keccakf(a);
      break;
    }
  }
  for (int i = 0; i < 32; i++) out[i] = (uint8_t)(a[i / 8] >> (8 * (i % 8)));
}

// The 41-byte PoW message for (state, hi, lo).
static inline void pow_message(const uint8_t s[32], uint32_t hi, uint32_t lo, uint8_t msg[41]) {
  msg[0] = 0x04;
  memcpy(msg + 1, s, 32);
  uint64_t n = ((uint64_t)hi << 32) | lo;
  for (int i = 0; i < 8; i++) msg[33 + i] = (uint8_t)(n >> (56 - 8 * i));
}

static inline void pow_hash(const uint8_t s[32], uint32_t hi, uint32_t lo, uint8_t h[32]) {
  uint8_t msg[41];
  pow_message(s, hi, lo, msg);
  ref_keccak256(msg, 41, h);
}

// First `bits` bits of h, MSB first from byte 0, are all zero.
static inline int leading_zero_bits_ok(const uint8_t h[32], int bits) {
  for (int i = 0; i < bits; i++)
    if (h[i / 8] & (0x80 >> (i % 8))) return 0;
  return 1;
}

// The host re-check of plan §3.4: both words < P and the bits; one Keccak.
static inline int pow_hash_ok(const uint8_t s[32], uint32_t hi, uint32_t lo, int bits) {
  if (hi >= BABYBEAR_P || lo >= BABYBEAR_P) return 0;
  uint8_t h[32];
  pow_hash(s, hi, lo, h);
  return leading_zero_bits_ok(h, bits);
}

// Smallest valid nonce at or after (hi, lo) in the grinder's order (lo over 0..P within each hi,
// then hi + 1 mod P), searching at most `max_attempts`. Returns 1 and sets *out_hi/*out_lo if found.
static inline int ref_grind(const uint8_t s[32], int bits, uint32_t hi, uint32_t lo,
                            uint64_t max_attempts, uint32_t *out_hi, uint32_t *out_lo) {
  uint8_t msg[41], h[32];
  pow_message(s, hi, lo, msg);
  for (uint64_t k = 0; k < max_attempts; k++) {
    uint64_t n = ((uint64_t)hi << 32) | lo;
    for (int i = 0; i < 8; i++) msg[33 + i] = (uint8_t)(n >> (56 - 8 * i));
    ref_keccak256(msg, 41, h);
    if (leading_zero_bits_ok(h, bits)) {
      *out_hi = hi;
      *out_lo = lo;
      return 1;
    }
    if (++lo == BABYBEAR_P) {
      lo = 0;
      hi = (hi + 1) % BABYBEAR_P;
    }
  }
  return 0;
}

static inline void to_hex(const uint8_t *b, size_t n, char *out) {
  static const char *hx = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[2 * i] = hx[b[i] >> 4];
    out[2 * i + 1] = hx[b[i] & 15];
  }
  out[2 * n] = 0;
}
