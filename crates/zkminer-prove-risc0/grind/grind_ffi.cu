// The Keccak STARK stage's query proof-of-work kernel in the CUDA and ROCm risc0 workers (risc0-full
// plan §3.4, App. B.5; its kernel in `grind_core.cuh`): one C entry
// point the worker calls on its command thread for a `Grind` command. hipcc builds this same file
// for the ROCm worker, with `hip/` first on its include path: `hip/cuda_runtime.h` maps each CUDA
// runtime call the grinder makes to HIP's.
//
// - It runs on the process's primary context (the one risc0 retains), on a non-blocking stream at
//   the device's greatest priority, in launches of 2^25 nonces (≈10 ms on an RTX 5080, ≈25 ms on
//   an RX 9070 XT) two deep, and sets no device flag or limit (the proof's context is shared).
// - A search returns the smallest valid nonce at or after its start (in nonce order, both words
//   below P, wrapping from the last high word to 0), the CPU grinder's answer, or none after
//   `max_nonces`.
// - A CUDA error ends the search with a message; it never exits the process.
#include <stdexcept>

#include "grind_core.cuh"

static void throw_fail(const char *m) { throw std::runtime_error(m); }

static Grinder *g_grinder = nullptr;

extern "C" int zkminer_grind(const uint8_t *state, int bits, uint64_t start, uint64_t max_nonces,
                             uint64_t *nonce_out, uint64_t *attempts_out, double *secs_out,
                             char *err, size_t err_len) {
  g_cuda_fail = throw_fail;
  try {
    if (!g_grinder) {
      Opts o;
      o.device = 0;  // the worker sees only its own card
      o.prio = "greatest";
      o.depth = 2;
      o.launch = 1u << 25;
      o.set_device_flags = false;
      g_grinder = new Grinder(o);
    }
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
    snprintf(err, err_len, "%s", e.what());
    return -1;
  }
}
