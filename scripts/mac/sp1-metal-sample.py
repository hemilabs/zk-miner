#!/usr/bin/env python3
"""The SP1 worker's benchmark on this Mac, with its memory sampled (SP1 Metal port, item ZS12: the
measuring step of the feedback procedure in docs/metal-port-notes/SP1-ZS12.md).

  python3 -I scripts/mac/sp1-metal-sample.py <zkminer-prove-sp1> <out prefix> [VAR=value ...]

Runs `<zkminer-prove-sp1> --benchmark` (the miner's warm-up, its benchmark suite with a Groth16 proof,
and the zkop-mix score) in a process group of its own, with SP1 on Metal turned on for this run only
(ZKMINER_SP1_METAL=1) and RUST_LOG=info; VAR=value pairs are added to its environment (for example
SP1_METAL_TIER_SETTINGS=2^27 on a 24 GB Mac, or ZKMINER_WORKER_MAX_FOOTPRINT_BYTES=<RAM - 3 GiB>,
the ceiling the miner gives its workers). Every 0.25 s it samples each process of that group by
`phys_footprint` (proc_pid_rusage, what macOS charges a process for, GPU buffers included): the
worker, sp1-gpu-server-metal and its Groth16 CPU helper, and the Mac's free + inactive memory, wired
memory, compressor and swap.

Writes <out>.log (the worker's output), <out>.samples (one JSON object per sample) and
<out>.summary (exit code, wall time, the peaks in GiB: `sh` is the server + Groth16 helper peak
that goes into sp1_metal_macs.rs, `group` the whole group's). Ends the group, and any server it
left, when the worker exits or after BENCH_TIMEOUT seconds (default 1500). Reads and writes nothing
else, sends nothing anywhere. Python 3 standard library only.
"""
import ctypes
import json
import os
import re
import signal
import struct
import subprocess
import sys
import threading
import time

GIB = float(1 << 30)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    worker, out = sys.argv[1], sys.argv[2]
    extra = dict(kv.split("=", 1) for kv in sys.argv[3:])
    timeout = float(extra.pop("BENCH_TIMEOUT", "1500"))
    env = dict(os.environ, ZKMINER_SP1_METAL="1", RUST_LOG=os.environ.get("RUST_LOG", "info"))
    env.update(extra)
    libproc = ctypes.CDLL("/usr/lib/libproc.dylib")

    def footprint(pid):
        # rusage_info_v2: ri_phys_footprint is the u64 at byte offset 72.
        buf = ctypes.create_string_buffer(512)
        if libproc.proc_pid_rusage(ctypes.c_int(pid), ctypes.c_int(2), buf) != 0:
            return None
        return struct.unpack_from("<Q", buf.raw, 72)[0] / GIB

    def vm():
        text = subprocess.run(["vm_stat"], capture_output=True, text=True).stdout
        page = int(re.search(r"page size of (\d+) bytes", text).group(1))

        def pages(key):
            line = [l for l in text.splitlines() if l.startswith(key)][0]
            return int(line.split(":")[1].strip(" ."))

        swap = re.search(
            r"used = ([\d.]+)M",
            subprocess.run(["sysctl", "-n", "vm.swapusage"], capture_output=True, text=True).stdout,
        )
        return {
            "avail": round((pages("Pages free") + pages("Pages inactive") + pages("Pages speculative")) * page / GIB, 2),
            "wired": round(pages("Pages wired down") * page / GIB, 2),
            "compressed": round(pages("Pages occupied by compressor") * page / GIB, 2),
            "swap": round(float(swap.group(1)) / 1024, 2) if swap else None,
        }

    t0 = time.time()
    log = open(out + ".log", "w")
    child = subprocess.Popen(
        [worker, "--benchmark"],
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=log,
        env=env,
        preexec_fn=os.setpgrp,
    )
    group = child.pid
    peak = {}
    stop = threading.Event()

    def sample():
        with open(out + ".samples", "w") as f:
            while not stop.is_set():
                row = {"t": round(time.time() - t0, 1)}
                pids = subprocess.run(["pgrep", "-g", str(group)], capture_output=True, text=True).stdout.split()
                for pid in pids:
                    args = subprocess.run(["ps", "-o", "args=", "-p", pid], capture_output=True, text=True).stdout
                    name = "helper" if "helper" in args else ("server" if "sp1-gpu-server" in args else "worker")
                    value = footprint(int(pid))
                    if value is not None:
                        row[name] = round(row.get(name, 0) + value, 3)
                row.update(vm())
                row["sh"] = round(row.get("server", 0) + row.get("helper", 0), 3)
                row["group"] = round(row["sh"] + row.get("worker", 0), 3)
                for k in ("worker", "server", "helper", "sh", "group", "wired", "compressed", "swap"):
                    if row.get(k) is not None:
                        peak[k] = max(peak.get(k, 0), row[k])
                peak["avail_low"] = min(peak.get("avail_low", 1e9), row["avail"])
                f.write(json.dumps(row) + "\n")
                f.flush()
                stop.wait(0.25)

    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()
    try:
        rc = child.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        rc = "timeout"
    finally:
        stop.set()
        sampler.join(5)
        try:
            os.killpg(group, signal.SIGKILL)
        except OSError:
            pass
    left = subprocess.run(["pgrep", "-g", str(group)], capture_output=True, text=True).stdout.split()
    summary = {"rc": rc, "secs": round(time.time() - t0, 1), "peaks_gib": peak, "left_running": left}
    with open(out + ".summary", "w") as f:
        f.write(json.dumps(summary, indent=1) + "\n")
    print(json.dumps(summary))
    return 0 if rc == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
