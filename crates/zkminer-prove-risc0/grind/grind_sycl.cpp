// The Keccak STARK stage's query proof-of-work kernel in the Intel (SYCL) risc0 worker (risc0-full
// plan §3.4, App. B.5): a SYCL grinder (bit-interleaved
// 32-bit lanes, which Arc runs about 44% faster than 64-bit lanes because it has no 64-bit integer
// ALU), behind the same C entry point as the CUDA worker's `grind_ffi.cu`.
//
// - It runs on the worker's own GPU (the default GPU selector: the worker's ONEAPI_DEVICE_SELECTOR
//   names only its card), on an in-order queue of its own at high priority, in launches of 2^25
//   nonces two deep.
// - A search returns the smallest valid nonce at or after its start (in nonce order, both words
//   below P, wrapping from the last high word to 0), the CPU grinder's answer, or none after
//   `max_nonces`.
// - A SYCL error (synchronous or asynchronous) ends the search with a message; it never exits the
//   process.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <algorithm>
#include <exception>
#include <mutex>
#include <stdexcept>
#include <string>
#include <sycl/sycl.hpp>
#include <vector>

#include "keccak_ref.h"

#define CHI(a, b, c) ((a) ^ (~(b) & (c)))
static inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
#define ROTL32(x, n) rotl32((x), (n))
#include "keccak_round32.inc"

namespace {

struct LaunchParams {
  uint64_t s0, s1, s2, s3;  // message lanes 0..3: 0x04 || s[0..30], little-endian
  uint64_t mask;            // the nonce is valid iff (output lane 0 & mask) == 0
  uint32_t s31;             // s[31], byte 32 of the message
  uint32_t hi_be;           // bswap32(hi): message bytes 33..36
  uint32_t lo_base;         // first lo of this launch
  uint32_t count;           // nonces in this launch; lo_base + count <= P
};

inline uint32_t bswap32_dev(uint32_t x) {
  return (x >> 24) | ((x >> 8) & 0xFF00u) | ((x << 8) & 0xFF0000u) | (x << 24);
}

// A 64-bit lane as (even bits, odd bits).
inline uint32_t unzip_even(uint32_t x) {
  x &= 0x55555555u;
  x = (x | (x >> 1)) & 0x33333333u;
  x = (x | (x >> 2)) & 0x0F0F0F0Fu;
  x = (x | (x >> 4)) & 0x00FF00FFu;
  x = (x | (x >> 8)) & 0x0000FFFFu;
  return x;
}
inline void il64(uint64_t v, uint32_t &e, uint32_t &o) {
  uint32_t lo = (uint32_t)v, hi = (uint32_t)(v >> 32);
  e = unzip_even(lo) | (unzip_even(hi) << 16);
  o = unzip_even(lo >> 1) | (unzip_even(hi >> 1) << 16);
}

// Output lane 0 of Keccak-256 of the 41-byte PoW message for (p, lo), interleaved.
inline void pow_keccak_lane0(const LaunchParams &p, uint32_t lo, uint32_t &e0, uint32_t &o0) {
  uint32_t lo_be = bswap32_dev(lo);
  uint32_t a0e, a0o, a1e, a1o, a2e, a2o, a3e, a3o, a4e, a4o, a5e, a5o;
  il64(p.s0, a0e, a0o);
  il64(p.s1, a1e, a1o);
  il64(p.s2, a2e, a2o);
  il64(p.s3, a3e, a3o);
  // bytes 32..39: s[31], BE32(hi), the top three bytes of BE32(lo)
  il64((uint64_t)p.s31 | ((uint64_t)p.hi_be << 8) | ((uint64_t)(lo_be & 0x00FFFFFFu) << 40), a4e,
       a4o);
  // byte 40: the low byte of lo; byte 41: padding 0x01
  il64((uint64_t)(lo & 0xFFu) | 0x100ull, a5e, a5o);
  uint32_t a6e = 0, a6o = 0, a7e = 0, a7o = 0, a8e = 0, a8o = 0, a9e = 0, a9o = 0, a10e = 0,
           a10o = 0;
  uint32_t a11e = 0, a11o = 0, a12e = 0, a12o = 0, a13e = 0, a13o = 0, a14e = 0, a14o = 0,
           a15e = 0, a15o = 0;
  uint32_t a16e = 0, a16o = 0x80000000u;  // byte 135: padding 0x80 (bit 63, odd: odd bit 31)
  uint32_t a17e = 0, a17o = 0, a18e = 0, a18o = 0, a19e = 0, a19o = 0, a20e = 0, a20o = 0,
           a21e = 0, a21o = 0;
  uint32_t a22e = 0, a22o = 0, a23e = 0, a23o = 0, a24e = 0, a24o = 0;
  const uint32_t RC[48] = KECCAK_RC32_INIT;
#pragma unroll
  for (int r = 0; r < 24; r++) {
    KECCAK_ROUND32(RC[2 * r], RC[2 * r + 1]);
  }
  e0 = a0e;
  o0 = a0o;
}

double now_mono() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec * 1e-9;
}

uint64_t bits_mask(int bits) {
  // First `bits` bits of bytes 0..7 MSB first == bits of lane 0 (little-endian) under this mask.
  uint64_t be = bits >= 64 ? ~0ull : (bits <= 0 ? 0 : ~0ull << (64 - bits));
  return __builtin_bswap64(be);
}

LaunchParams make_params(const uint8_t s[32], uint32_t hi, int bits) {
  uint8_t msg[41];
  pow_message(s, hi, 0, msg);
  LaunchParams p;
  memset(&p, 0, sizeof p);
  uint64_t l[4];
  for (int i = 0; i < 4; i++) {
    uint64_t w = 0;
    for (int j = 7; j >= 0; j--) w = (w << 8) | msg[8 * i + j];
    l[i] = w;
  }
  p.s0 = l[0], p.s1 = l[1], p.s2 = l[2], p.s3 = l[3];
  p.s31 = s[31];
  p.hi_be = __builtin_bswap32(hi);
  p.mask = bits_mask(bits);
  return p;
}

constexpr int DEPTH = 2;
constexpr uint32_t LAUNCH = 1u << 25;
constexpr int WG = 256;

struct Grinder {
  sycl::queue q;
  uint32_t *d_found = nullptr, *h_found = nullptr;
  size_t global_max = 0;
  std::mutex async_mu;
  std::string async_error;

  Grinder()
      : q(sycl::gpu_selector_v,
          [this](sycl::exception_list errs) {
            std::lock_guard<std::mutex> g(async_mu);
            for (auto &e : errs) {
              try {
                std::rethrow_exception(e);
              } catch (const std::exception &x) {
                if (async_error.empty()) async_error = x.what();
              }
            }
          },
          sycl::property_list{sycl::property::queue::in_order(),
                              sycl::ext::oneapi::property::queue::priority_high()}) {
    d_found = sycl::malloc_device<uint32_t>(DEPTH, q);
    h_found = sycl::malloc_host<uint32_t>(DEPTH, q);
    if (!d_found || !h_found) throw std::runtime_error("could not allocate the result words");
    size_t cus = q.get_device().get_info<sycl::info::device::max_compute_units>();
    // Enough work-items to fill the device several times; each loops over its share of a launch.
    global_max = cus * 8 * (size_t)WG;
  }

  void check_async() {
    q.throw_asynchronous();
    std::lock_guard<std::mutex> g(async_mu);
    if (!async_error.empty()) {
      std::string e = async_error;
      async_error.clear();
      throw std::runtime_error(e);
    }
  }

  // Queues one launch and the copy of its result word; returns the copy's event.
  sycl::event issue(int slot, const LaunchParams &p) {
    size_t wi = std::min<size_t>(global_max, ((p.count + WG - 1) / WG) * (size_t)WG);
    uint32_t per = (uint32_t)((p.count + wi - 1) / wi);
    uint32_t *f = d_found + slot;
    q.fill(f, 0xFFFFFFFFu, 1);
    q.parallel_for(sycl::nd_range<1>(wi, WG), [=](sycl::nd_item<1> it) {
      uint32_t tid = (uint32_t)it.get_global_id(0), stride = (uint32_t)it.get_global_range(0);
      uint32_t me, mo;
      il64(p.mask, me, mo);
      uint32_t best = 0xFFFFFFFFu;
      for (uint32_t k = 0; k < per; k++) {
        uint32_t off = tid + k * stride;
        if (off >= p.count) break;
        uint32_t lo = p.lo_base + off;
        uint32_t e0, o0;
        pow_keccak_lane0(p, lo, e0, o0);
        if (((e0 & me) | (o0 & mo)) == 0 && lo < best) best = lo;
      }
      if (best != 0xFFFFFFFFu) {
        sycl::atomic_ref<uint32_t, sycl::memory_order::relaxed, sycl::memory_scope::device,
                         sycl::access::address_space::global_space>
            a(*f);
        a.fetch_min(best);
      }
    });
    return q.memcpy(h_found + slot, f, sizeof(uint32_t));
  }

  struct Result {
    bool found = false;
    uint32_t hi = 0, lo = 0;
    uint64_t attempts = 0;  // nonces from the start up to and including the one found
    double secs = 0;
  };

  // Smallest valid nonce at or after (hi, lo); gives up after max_nonces. The queue is in order,
  // so waiting for launch i's copy also waits for every launch before it.
  Result search(const uint8_t s[32], int bits, uint32_t hi, uint32_t lo, uint64_t max_nonces) {
    struct Inflight {
      uint32_t hi, lo, count;
      uint64_t offset;  // nonces before this launch's first
      sycl::event done;
    };
    std::vector<Inflight> ring(DEPTH);
    Result r;
    double t0 = now_mono();
    uint64_t issued = 0;
    int head = 0, n = 0;
    LaunchParams p = make_params(s, hi, bits);
    uint32_t cur_hi = hi, cur_lo = lo;
    bool stop = false;
    while (true) {
      while (!stop && n < DEPTH) {
        uint32_t count = std::min<uint32_t>(LAUNCH, BABYBEAR_P - cur_lo);
        if (issued + count > max_nonces) count = (uint32_t)(max_nonces - issued);
        if (count == 0) {
          stop = true;
          break;
        }
        if (p.hi_be != __builtin_bswap32(cur_hi)) p = make_params(s, cur_hi, bits);
        p.lo_base = cur_lo;
        p.count = count;
        int slot = (head + n) % DEPTH;
        sycl::event done = issue(slot, p);
        ring[slot] = {cur_hi, cur_lo, count, issued, done};
        issued += count;
        n++;
        cur_lo += count;
        if (cur_lo == BABYBEAR_P) {
          cur_lo = 0;
          cur_hi = (cur_hi + 1) % BABYBEAR_P;
        }
      }
      if (n == 0) break;  // exhausted max_nonces
      Inflight &f = ring[head];
      f.done.wait();
      check_async();
      uint32_t got = h_found[head];
      head = (head + 1) % DEPTH;
      n--;
      if (got != 0xFFFFFFFFu) {
        r.found = true;
        r.hi = f.hi;
        r.lo = got;
        r.attempts = f.offset + (got - f.lo) + 1;
        q.wait();  // drain what is still queued
        check_async();
        break;
      }
    }
    r.secs = now_mono() - t0;
    if (!r.found) r.attempts = issued;
    return r;
  }
};

Grinder *g_grinder = nullptr;

}  // namespace

extern "C" int zkminer_grind(const uint8_t *state, int bits, uint64_t start, uint64_t max_nonces,
                             uint64_t *nonce_out, uint64_t *attempts_out, double *secs_out,
                             char *err, size_t err_len) {
  try {
    if (!g_grinder) g_grinder = new Grinder();
    uint32_t hi = (uint32_t)((start >> 32) % BABYBEAR_P);
    uint32_t lo = (uint32_t)start;
    if (lo >= BABYBEAR_P) {
      lo = 0;
      hi = (hi + 1) % BABYBEAR_P;
    }
    uint8_t s[32];
    memcpy(s, state, 32);
    Grinder::Result r = g_grinder->search(s, bits, hi, lo, max_nonces);
    *attempts_out = r.attempts;
    *secs_out = r.secs;
    if (!r.found) return 1;
    *nonce_out = ((uint64_t)r.hi << 32) | (uint64_t)r.lo;
    return 0;
  } catch (const std::exception &e) {
    snprintf(err, err_len, "SYCL error: %s", e.what());
    return -1;
  }
}
