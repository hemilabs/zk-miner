// grind_core.cuh: the CUDA PoW kernel and its host-side launcher, shared by kgrind (CLI) and
// libkgrind_inproc.so (the in-process LD_PRELOAD grinder). See kgrind.cu for the scheme.
#pragma once
#include <cuda_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <chrono>
#include <string>
#include <vector>

#include "keccak_ref.h"

#include <signal.h>

// What a CUDA error does: the CLI exits; the in-process grinder throws, ending only its own thread.
static void (*g_cuda_fail)(const char *what) = nullptr;
// Set by a signal (CLI) or the process's exit (in-process): stop issuing launches, drain, return.
static volatile sig_atomic_t g_stop = 0;
// Where the grinder's status lines go (stderr for the CLI, the shim's log file in-process).
static FILE *g_diag = stderr;

#define CK(x)                                                                                    \
  do {                                                                                           \
    cudaError_t e_ = (x);                                                                        \
    if (e_ != cudaSuccess) {                                                                     \
      char m_[512];                                                                              \
      snprintf(m_, sizeof m_, "CUDA error %s at %s:%d: %s", cudaGetErrorName(e_), __FILE__,     \
               __LINE__, cudaGetErrorString(e_));                                                \
      if (g_cuda_fail) g_cuda_fail(m_);                                                          \
      fprintf(stderr, "%s\n", m_);                                                               \
      exit(3);                                                                                   \
    }                                                                                            \
  } while (0)

// ---------------------------------------------------------------------------------------------
// Device side
// ---------------------------------------------------------------------------------------------

#ifdef ROT_FUNNEL
__device__ __forceinline__ uint64_t rotl64(uint64_t x, int n) {
  uint32_t lo = (uint32_t)x, hi = (uint32_t)(x >> 32), nlo, nhi;
  if (n < 32) {
    nhi = __funnelshift_l(lo, hi, n);
    nlo = __funnelshift_l(hi, lo, n);
  } else {
    nhi = __funnelshift_l(hi, lo, n - 32);
    nlo = __funnelshift_l(lo, hi, n - 32);
  }
  return ((uint64_t)nhi << 32) | nlo;
}
#else
__device__ __forceinline__ uint64_t rotl64(uint64_t x, int n) {
  return (x << n) | (x >> (64 - n));
}
#endif
#define ROTL64(x, n) rotl64((x), (n))
#define CHI(a, b, c) ((a) ^ (~(b) & (c)))
#include "keccak_round.inc"

__constant__ uint64_t d_RC[24];

struct LaunchParams {
  uint64_t s0, s1, s2, s3;  // message lanes 0..3: 0x04 || s[0..30], little-endian
  uint64_t mask;            // the nonce is valid iff (output lane 0 & mask) == 0
  uint32_t s31;             // s[31], byte 32 of the message
  uint32_t hi_be;           // bswap32(hi): message bytes 33..36
  uint32_t lo_base;         // first lo of this launch
  uint32_t count;           // nonces in this launch; lo_base + count <= P
};

// Keccak-256 of the 41-byte PoW message for (p, lo); writes the first NOUT output lanes.
template <int NOUT>
__device__ __forceinline__ void pow_keccak(const LaunchParams &p, uint32_t lo, uint64_t *out) {
  uint32_t lo_be = __byte_perm(lo, 0, 0x0123);
  uint64_t a0 = p.s0, a1 = p.s1, a2 = p.s2, a3 = p.s3;
  // bytes 32..39: s[31], BE32(hi), the top three bytes of BE32(lo)
  uint64_t a4 = (uint64_t)p.s31 | ((uint64_t)p.hi_be << 8) | ((uint64_t)(lo_be & 0x00FFFFFFu) << 40);
  // byte 40: the low byte of lo; byte 41: padding 0x01
  uint64_t a5 = (uint64_t)(lo & 0xFFu) | 0x100ull;
  uint64_t a6 = 0, a7 = 0, a8 = 0, a9 = 0, a10 = 0, a11 = 0, a12 = 0, a13 = 0, a14 = 0, a15 = 0;
  uint64_t a16 = 0x8000000000000000ull;  // byte 135: padding 0x80
  uint64_t a17 = 0, a18 = 0, a19 = 0, a20 = 0, a21 = 0, a22 = 0, a23 = 0, a24 = 0;
#pragma unroll
  for (int r = 0; r < 24; r++) {
    KECCAK_ROUND(d_RC[r]);
  }
  out[0] = a0;
  if (NOUT > 1) out[1] = a1;
  if (NOUT > 2) out[2] = a2;
  if (NOUT > 3) out[3] = a3;
}

__global__ void __launch_bounds__(256) grind_kernel(LaunchParams p, uint32_t per_thread,
                                                    uint32_t *found_lo) {
  uint32_t tid = blockIdx.x * blockDim.x + threadIdx.x;
  uint32_t stride = gridDim.x * blockDim.x;
  uint32_t best = 0xFFFFFFFFu;
  for (uint32_t k = 0; k < per_thread; k++) {
    uint32_t off = tid + k * stride;
    if (off >= p.count) break;
    uint32_t lo = p.lo_base + off;
    uint64_t h[1];
    pow_keccak<1>(p, lo, h);
    if ((h[0] & p.mask) == 0 && lo < best) best = lo;
  }
  if (best != 0xFFFFFFFFu) atomicMin(found_lo, best);
}

// Full 32-byte hashes, for the self-test's GPU == CPU comparison.
__global__ void hash_kernel(LaunchParams p, const uint32_t *los, int n, uint64_t *out) {
  int i = blockIdx.x * blockDim.x + threadIdx.x;
  if (i >= n) return;
  uint64_t h[4];
  pow_keccak<4>(p, los[i], h);
  for (int j = 0; j < 4; j++) out[4 * i + j] = h[j];
}

// ---------------------------------------------------------------------------------------------
// Host side
// ---------------------------------------------------------------------------------------------

// Portable (Linux and Windows, where nvcc's host compiler is MSVC): std::chrono, not clock_gettime,
// and the byte swaps by each compiler's own intrinsic.
static double now_mono() {
  return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
static double now_real() {
  return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
}
static inline uint64_t host_bswap64(uint64_t x) {
#if defined(_MSC_VER) && !defined(__clang__)
  return _byteswap_uint64(x);
#else
  return __builtin_bswap64(x);
#endif
}
static inline uint32_t host_bswap32(uint32_t x) {
#if defined(_MSC_VER) && !defined(__clang__)
  return _byteswap_ulong(x);
#else
  return __builtin_bswap32(x);
#endif
}

static uint64_t splitmix64(uint64_t *x) {
  uint64_t z = (*x += 0x9e3779b97f4a7c15ull);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
  return z ^ (z >> 31);
}

static uint64_t bits_mask(int bits) {
  // First `bits` bits of bytes 0..7 MSB first == bits of lane 0 (little-endian) under this mask.
  uint64_t be = bits >= 64 ? ~0ull : (bits <= 0 ? 0 : ~0ull << (64 - bits));
  return host_bswap64(be);
}

static LaunchParams make_params(const uint8_t s[32], uint32_t hi, int bits) {
  uint8_t msg[41];
  pow_message(s, hi, 0, msg);
  LaunchParams p;
  memset(&p, 0, sizeof p);
  uint64_t lanes[4];
  for (int i = 0; i < 4; i++) {
    uint64_t w = 0;
    for (int j = 7; j >= 0; j--) w = (w << 8) | msg[8 * i + j];
    lanes[i] = w;
  }
  p.s0 = lanes[0];
  p.s1 = lanes[1];
  p.s2 = lanes[2];
  p.s3 = lanes[3];
  p.s31 = s[31];
  p.hi_be = host_bswap32(hi);
  p.mask = bits_mask(bits);
  return p;
}

struct Opts {
  int device = 0;
  std::string prio = "greatest";
  int depth = 2;
  uint32_t launch = 1u << 25;  // nonces per launch
  int block = 256;
  int blocks_per_sm = 0;  // 0: occupancy calculator
  bool spin = false;
  bool set_device_flags = true;  // false in-process: the primary context's flags are the proof's
  // search
  int bits = 32;
  int count = 10;
  double duration = 0;  // >0: keep starting searches until this many seconds have passed
  double start_delay = 0, gap = 0;
  uint64_t seed = 1;
  const char *launch_log = nullptr;
  FILE *launch_log_fp = nullptr;  // already open (in-process: opened before the worker confines)
  // bench
  std::vector<uint32_t> sizes;
  double secs = 3;
};

struct Grinder {
  Opts o;
  cudaStream_t stream;
  int grid_max = 0, sms = 0, prio_val = 0, prio_least = 0, prio_greatest = 0;
  uint32_t *d_found = nullptr, *h_found = nullptr;
  std::vector<cudaEvent_t> ev_start, ev_done;
  FILE *llog = nullptr;
  // Per-launch GPU durations (ms) since the last reset, for the statistics.
  std::vector<float> launch_ms;

  explicit Grinder(const Opts &opts) : o(opts) {
    CK(cudaSetDevice(o.device));
    if (o.set_device_flags)
      CK(cudaSetDeviceFlags(o.spin ? cudaDeviceScheduleSpin : cudaDeviceScheduleBlockingSync));
    CK(cudaMemcpyToSymbol(d_RC, KECCAK_RC, sizeof KECCAK_RC));
    cudaDeviceProp prop;
    CK(cudaGetDeviceProperties(&prop, o.device));
    sms = prop.multiProcessorCount;
    int occ = 0;
    CK(cudaOccupancyMaxActiveBlocksPerMultiprocessor(&occ, grind_kernel, o.block, 0));
    int bps = o.blocks_per_sm > 0 ? o.blocks_per_sm : occ;
    grid_max = sms * bps;
    CK(cudaDeviceGetStreamPriorityRange(&prio_least, &prio_greatest));
    if (o.prio == "greatest")
      prio_val = prio_greatest;
    else if (o.prio == "least")
      prio_val = prio_least;
    else if (o.prio == "default")
      prio_val = 0;
    else
      prio_val = atoi(o.prio.c_str());
    CK(cudaStreamCreateWithPriority(&stream, cudaStreamNonBlocking, prio_val));
    CK(cudaMalloc(&d_found, sizeof(uint32_t) * o.depth));
    CK(cudaMallocHost(&h_found, sizeof(uint32_t) * o.depth));
    ev_start.resize(o.depth);
    ev_done.resize(o.depth);
    unsigned evflags = o.spin ? cudaEventDefault : cudaEventBlockingSync;
    for (int i = 0; i < o.depth; i++) {
      CK(cudaEventCreateWithFlags(&ev_start[i], evflags));
      CK(cudaEventCreateWithFlags(&ev_done[i], evflags));
    }
    cudaFuncAttributes fa;
    CK(cudaFuncGetAttributes(&fa, grind_kernel));
    fprintf(g_diag,
            "device %d: %s, sm_%d%d, %d SMs; kernel %d regs/thread, occupancy %d blocks/SM of %d; "
            "grid %d; stream priority %d (range least %d .. greatest %d); depth %d; %s sync\n",
            o.device, prop.name, prop.major, prop.minor, sms, fa.numRegs, occ, o.block, grid_max,
            prio_val, prio_least, prio_greatest, o.depth, o.spin ? "spin" : "blocking");
    if (o.launch_log_fp) {
      llog = o.launch_log_fp;
      fprintf(llog, "# t_done_real gpu_ms nonces\n");
    } else if (o.launch_log) {
      llog = fopen(o.launch_log, "w");
      if (!llog) {
        perror(o.launch_log);
        exit(2);
      }
      fprintf(llog, "# t_done_real gpu_ms nonces\n");
    }
  }

  void issue(int slot, const LaunchParams &p) {
    uint32_t threads_needed = (p.count + o.block - 1) / o.block;
    int grid = (int)std::min<uint32_t>(grid_max, threads_needed);
    uint32_t per_thread = (p.count + (uint32_t)grid * o.block - 1) / ((uint32_t)grid * o.block);
    CK(cudaEventRecord(ev_start[slot], stream));
    CK(cudaMemsetAsync(d_found + slot, 0xFF, sizeof(uint32_t), stream));
    grind_kernel<<<grid, o.block, 0, stream>>>(p, per_thread, d_found + slot);
    CK(cudaGetLastError());
    CK(cudaMemcpyAsync(h_found + slot, d_found + slot, sizeof(uint32_t), cudaMemcpyDeviceToHost,
                       stream));
    CK(cudaEventRecord(ev_done[slot], stream));
  }

  // Waits for `slot`; returns its smallest valid lo or 0xFFFFFFFF.
  uint32_t wait(int slot, uint32_t nonces) {
    CK(cudaEventSynchronize(ev_done[slot]));
    float ms = 0;
    CK(cudaEventElapsedTime(&ms, ev_start[slot], ev_done[slot]));
    launch_ms.push_back(ms);
    if (llog) {
      fprintf(llog, "%.6f %.4f %u\n", now_real(), ms, nonces);
      fflush(llog);
    }
    return h_found[slot];
  }

  struct Result {
    bool found = false;
    uint32_t hi = 0, lo = 0;
    uint64_t attempts = 0;  // nonces from the start up to and including the one found
    uint64_t launches = 0;
    double secs = 0;
  };

  // Smallest valid nonce at or after (hi, lo); gives up after max_nonces (0: never).
  Result search(const uint8_t s[32], int bits, uint32_t hi, uint32_t lo, uint64_t max_nonces = 0) {
    struct Inflight {
      uint32_t hi, lo, count;
      uint64_t offset;  // nonces before this launch's first
    };
    std::vector<Inflight> ring(o.depth);
    Result r;
    double t0 = now_mono();
    uint64_t issued = 0;
    int head = 0, n_inflight = 0;
    LaunchParams p = make_params(s, hi, bits);
    uint32_t cur_hi = hi, cur_lo = lo;
    bool stop_issuing = false;
    while (true) {
      if (g_stop) stop_issuing = true;
      while (!stop_issuing && n_inflight < o.depth) {
        uint32_t count = std::min<uint32_t>(o.launch, BABYBEAR_P - cur_lo);
        if (max_nonces && issued + count > max_nonces) count = (uint32_t)(max_nonces - issued);
        if (count == 0) {
          stop_issuing = true;
          break;
        }
        if (p.hi_be != host_bswap32(cur_hi)) p = make_params(s, cur_hi, bits);
        p.lo_base = cur_lo;
        p.count = count;
        int slot = (head + n_inflight) % o.depth;
        issue(slot, p);
        ring[slot] = {cur_hi, cur_lo, count, issued};
        issued += count;
        n_inflight++;
        r.launches++;
        cur_lo += count;
        if (cur_lo == BABYBEAR_P) {
          cur_lo = 0;
          cur_hi = (cur_hi + 1) % BABYBEAR_P;
        }
      }
      if (n_inflight == 0) break;  // exhausted max_nonces
      Inflight f = ring[head];
      uint32_t got = wait(head, f.count);
      head = (head + 1) % o.depth;
      n_inflight--;
      if (got != 0xFFFFFFFFu) {
        r.found = true;
        r.hi = f.hi;
        r.lo = got;
        r.attempts = f.offset + (got - f.lo) + 1;
        // Drain what is still queued (the router would cancel it; here it just finishes).
        while (n_inflight > 0) {
          wait(head, ring[head].count);
          head = (head + 1) % o.depth;
          n_inflight--;
        }
        break;
      }
    }
    r.secs = now_mono() - t0;
    if (!r.found) r.attempts = issued;
    return r;
  }

  ~Grinder() {
    if (llog) fclose(llog);
    cudaStreamSynchronize(stream);
    for (int i = 0; i < o.depth; i++) {
      cudaEventDestroy(ev_start[i]);
      cudaEventDestroy(ev_done[i]);
    }
    cudaFree(d_found);
    cudaFreeHost(h_found);
    cudaStreamDestroy(stream);
  }
};

static void random_state(uint64_t *rng, uint8_t s[32]) {
  for (int i = 0; i < 4; i++) {
    uint64_t v = splitmix64(rng);
    memcpy(s + 8 * i, &v, 8);
  }
}

static void parse_hex(const char *hex, std::vector<uint8_t> &out) {
  out.clear();
  size_t n = strlen(hex);
  if (n >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex += 2, n -= 2;
  for (size_t i = 0; i + 1 < n + 1 && i < n; i += 2) {
    unsigned v;
    sscanf(hex + i, "%2x", &v);
    out.push_back((uint8_t)v);
  }
}

