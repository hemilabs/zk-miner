//! SP1 Metal port ZS11, with the real workers on the Apple GPU: the RISC Zero Metal worker and the
//! SP1 worker with its `sp1-gpu-server-metal`, discovered and spawned as `zkminer run` does.
//!
//! - **A.** While a RISC Zero proof holds the GPU, an SP1 server start in the background waits: an
//!   SP1 warm-up retires its server and would prewarm a new one at once; the new one starts only
//!   after the RISC Zero proof has ended (the busy marker), and the SP1 group stays small until then.
//! - **B.** A RISC Zero proof that does not fit beside the idle, prewarmed SP1 server (a memory hog
//!   takes the rest) is admitted by the claim gate and proves after the dispatcher recycles the SP1
//!   worker and its server group: the two never both hold their memory.
//! - **C.** The other way: an SP1 proof, charged ZS3's table figure on a Mac plus its guest
//!   (ZS13b), recycles the idle RISC Zero worker it does not fit beside, and proves. It is sent
//!   as a claim sends it, with the guest's claim-time measurement (`prove_min_vram`); `prove` has
//!   none, so it would be charged the whole 4 GiB Mac measurement cap on top.
//!
//! `#[ignore]`d: real GPU proofs, a memory hog of several GiB, minutes. Needs
//! `ZKMINER_TEST_PROVERS_DIR` holding `zkminer-prove-risc0-metal`, `zkminer-prove-sp1` and
//! `sp1-gpu-server-metal` built from this tree (protocol version), SP1 on (`ZKMINER_SP1_METAL=1`),
//! SP1's Groth16 circuit and RISC Zero's Groth16 extension in `HOME`, the guests built
//! (`target/riscv-guest`, `ZKMINER_SP1_GUESTS_DIR`), and `ZKMINER_TEST_HOG` naming the hog script
//! (`hog.py <GiB> <seconds> <log>`, which holds incompressible memory). Run it alone, exclusive on the
//! GPU (`gpu-run --huge`), with memguard running:
//!   ZKMINER_TEST_PROVERS_DIR=... ZKMINER_TEST_HOG=... ZKMINER_SP1_METAL=1 cargo test --release \
//!     -p zkminer-prover --test sp1_metal_coexistence_live -- --ignored --test-threads=1 --nocapture
#![cfg(target_os = "macos")]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use zkminer_prover::dispatcher::{JobCards, WorkerPool};
use zkminer_prover::memory;
use zkminer_prover::sp1_metal_coexist::{self as coexist, Kind};

const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
const RISC0: &str = "risc0:metal:0";
const SP1: &str = "sp1:metal:0";
/// The SP1 fibonacci guest's claim-time measurement (`peak_host_bytes`) that phase C sends its
/// proof with, as a claim does. Measured from 32 KiB to about 9 MiB (SP1-ZS13b.md: the claim sim's
/// runs and review r2's); 64 KiB is a typical value, and the charge difference across that range
/// (under 0.01 GiB) does not change what the phase tests.
const SP1_FIB_GUEST_PEAK: u64 = 64 << 10;

fn gib(b: u64) -> String {
    format!("{:.2} GiB", b as f64 / GIB)
}

/// The memory hog: `hog.py <GiB> <seconds> <log>`, ready once its log says so.
struct Hog(std::process::Child);

impl Hog {
    fn start(script: &Path, bytes: u64, log: &Path) -> Hog {
        let g = format!("{:.2}", bytes as f64 / GIB);
        let child = std::process::Command::new("python3")
            .arg("-I")
            .arg(script)
            .args([g.as_str(), "900"])
            .arg(log)
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("hog");
        let started = Instant::now();
        while !std::fs::read_to_string(log).is_ok_and(|t| t.contains("\"ready\"")) {
            assert!(
                started.elapsed() < Duration::from_secs(120),
                "the hog never got ready"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
        // Let the free figure settle after the hog's pages land.
        std::thread::sleep(Duration::from_secs(3));
        Hog(child)
    }
}

impl Drop for Hog {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "real GPU proofs and a memory hog"]
fn risc0_and_sp1_never_both_hold_the_unified_memory() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .try_init();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let risc0_elf = std::fs::read(root.join(
        "target/riscv-guest/zkminer-prove-risc0/fibonacci/riscv32im-risc0-zkvm-elf/release/\
         fibonacci.bin",
    ))
    .expect("build the RISC Zero fibonacci guest first");
    let sp1_elf = std::fs::read(
        PathBuf::from(std::env::var_os("ZKMINER_SP1_GUESTS_DIR").expect("ZKMINER_SP1_GUESTS_DIR"))
            .join("fibonacci-sp1-guest"),
    )
    .expect("the SP1 fibonacci guest");
    let hog_script = PathBuf::from(std::env::var_os("ZKMINER_TEST_HOG").expect("ZKMINER_TEST_HOG"));
    let out = PathBuf::from(
        std::env::var_os("ZKMINER_TEST_OUT").unwrap_or_else(|| std::env::temp_dir().into()),
    );
    let fib_n: u32 = std::env::var("ZKMINER_TEST_RISC0_FIB_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_500_000);

    let dirs: Vec<PathBuf> = std::env::var_os("ZKMINER_TEST_PROVERS_DIR")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    let mut pool = WorkerPool::new(HashMap::new(), dirs, Some(Duration::from_secs(900)));
    let connected = pool.discover_and_spawn();
    assert!(
        connected.iter().any(|k| k == RISC0) && connected.iter().any(|k| k == SP1),
        "need {RISC0} and {SP1} (connected: {connected:?})"
    );
    let pool = &pool;
    let state = zkminer_prover::sp1_metal_state::state_file(
        &std::env::temp_dir(),
        std::process::id(),
        "metal-0",
    );
    let starting = coexist::starting_file(&state);
    let busy = zkminer_prover::sp1_metal_state::busy_file(
        &std::env::temp_dir(),
        std::process::id(),
        "metal-0",
    );
    let sp1_held = || pool.current_host_bytes_for_slot(SP1).unwrap_or(0);
    let budget = Some(Duration::from_secs(600));
    let small = 100u32.to_le_bytes();

    // The SP1 worker prewarms its server after the handshake: wait for it.
    let wait_prewarmed = |what: &str| {
        let t = Instant::now();
        while !(sp1_held() > 6 << 30 && !starting.exists()) {
            assert!(
                t.elapsed() < Duration::from_secs(120),
                "{what}: no prewarmed SP1 server after 120 s (holds {})",
                gib(sp1_held())
            );
            std::thread::sleep(Duration::from_millis(250));
        }
        eprintln!(
            "RESULT {what}: SP1 group prewarmed, {} after {:.1}s",
            gib(sp1_held()),
            t.elapsed().as_secs_f64()
        );
    };
    wait_prewarmed("start");

    // --- B. A RISC Zero proof recycles the idle SP1 group it does not fit beside -----------------
    let reserve = memory::DEFAULT_HOST_RESERVE_BYTES;
    let risc0_want = pool.expected_host_peak("risc0");
    let held_b = sp1_held();
    let avail = memory::mem_available_bytes().unwrap();
    // Leave 2 GiB too little for the RISC Zero proof (what its idle worker holds already counts
    // towards it); the SP1 group's memory covers it.
    let r0_resident = pool.current_host_bytes_for_slot(RISC0).unwrap_or(0);
    let target = (risc0_want + reserve)
        .saturating_sub(r0_resident)
        .saturating_sub(2 << 30);
    assert!(
        held_b > 4 << 30 && avail > target + (1 << 30),
        "phase B cannot be set up"
    );
    let hog_b = Hog::start(&hog_script, avail - target, &out.join("hog-b.jsonl"));
    let avail_b = memory::mem_available_bytes().unwrap();
    let total = memory::mem_total_bytes().unwrap();
    let old_rule = memory::can_admit(
        risc0_want,
        pool.current_host_bytes_for_slot(RISC0).unwrap_or(0),
        pool.reserved_host_memory(),
        avail_b,
        total,
        reserve,
    );
    let claim = pool.backend_fits_for_claim(risc0_want, "risc0", 0, 2);
    let sp1_pid = pool.worker_pid(SP1).unwrap_or(0);
    eprintln!(
        "RESULT B: hog {} ; {} available; RISC Zero wants {}; SP1 group holds {} (pid {sp1_pid}); \
         without recycling: {}; claim gate: {}",
        gib(avail - target),
        gib(avail_b),
        gib(risc0_want),
        gib(held_b),
        if old_rule { "admits" } else { "refuses" },
        if claim { "admits" } else { "refuses" },
    );
    let t = Instant::now();
    let b = pool.prove(RISC0, &risc0_elf, &small, None, budget, None);
    let sp1_after = pool.worker_pid(SP1).unwrap_or(0);
    eprintln!(
        "RESULT B: RISC Zero proof {} in {:.1}s; SP1 worker pid {sp1_pid} -> {sp1_after}, group {}",
        if b.is_ok() { "proved" } else { "FAILED" },
        t.elapsed().as_secs_f64(),
        gib(sp1_held())
    );
    drop(hog_b);
    assert!(!old_rule, "phase B fitted without recycling: not exercised");
    assert!(
        claim,
        "the claim gate refused RISC Zero beside an idle SP1 group"
    );
    b.expect("the RISC Zero proof of phase B");
    assert_ne!(sp1_after, sp1_pid, "the idle SP1 worker was not recycled");

    // --- C. An SP1 proof recycles the idle RISC Zero worker it does not fit beside ---------------
    std::thread::sleep(Duration::from_secs(3));
    let risc0_held = pool.current_host_bytes_for_slot(RISC0).unwrap_or(0);
    // ZS13b: the charge the proof is admitted at, with the guest's measurement as a claim has it.
    // The SP1 worker is down after B, so its level is unknown and there is no 2^27 fallback.
    let charge = pool.sp1_proof_charge(SP1_FIB_GUEST_PEAK);
    assert_eq!(charge.at_2p27, None, "{charge:?}");
    let sp1_want = charge.want;
    let avail = memory::mem_available_bytes().unwrap();
    let sp1_resident = pool.current_host_bytes_for_slot(SP1).unwrap_or(0);
    let target = (sp1_want + reserve)
        .saturating_sub(sp1_resident)
        .saturating_sub(risc0_held.min(4 << 30) / 2);
    eprintln!(
        "RESULT C: SP1 wants {} (ZS3's table figure on this Mac and {} bytes of guest); the idle \
         RISC Zero worker holds {}; {} available",
        gib(sp1_want),
        charge.guest,
        gib(risc0_held),
        gib(avail)
    );
    if risc0_held < 2 << 30 || avail <= target {
        eprintln!(
            "RESULT C: SKIPPED: the idle RISC Zero worker holds too little ({}) or memory is \
             already short ({} available, {} wanted)",
            gib(risc0_held),
            gib(avail),
            gib(target)
        );
    } else {
        let mut hog_c = vec![Hog::start(
            &hog_script,
            avail - target,
            &out.join("hog-c.jsonl"),
        )];
        // ZS13b fix round 1: memory still coming back from B can undo a small hog (0.63 GiB in
        // `f1-coexist`: 26.99 GiB available before it, 28.01 GiB after it). Top it up to the target,
        // at most twice.
        let mut avail_c = memory::mem_available_bytes().unwrap();
        for n in 1..=2 {
            if avail_c <= target + (256 << 20) {
                break;
            }
            eprintln!(
                "RESULT C: {} available after the hog, {} wanted: topping it up",
                gib(avail_c),
                gib(target)
            );
            hog_c.push(Hog::start(
                &hog_script,
                avail_c - target,
                &out.join(format!("hog-c{n}.jsonl")),
            ));
            avail_c = memory::mem_available_bytes().unwrap();
        }
        let old_rule = memory::can_admit(
            sp1_want,
            pool.current_host_bytes_for_slot(SP1).unwrap_or(0),
            pool.reserved_host_memory(),
            avail_c,
            total,
            reserve,
        );
        let r0_pid = pool.worker_pid(RISC0).unwrap_or(0);
        let t = Instant::now();
        let mut used = None;
        let c = pool.prove_min_vram(
            SP1,
            &sp1_elf,
            &small,
            None,
            budget,
            None,
            None,
            &[],
            &[],
            &mut used,
            None,
            None,
            None,
            JobCards::default(),
            SP1_FIB_GUEST_PEAK,
        );
        let r0_after = pool.worker_pid(RISC0).unwrap_or(0);
        eprintln!(
            "RESULT C: hog {}; {} available; without recycling: {}; SP1 proof {} in {:.1}s; RISC \
             Zero worker pid {r0_pid} -> {r0_after}",
            gib(avail - target),
            gib(avail_c),
            if old_rule { "admits" } else { "refuses" },
            match &c {
                Ok(p) => format!("proved (seal {} bytes)", p.seal.len()),
                Err(e) => format!("FAILED {e:#}"),
            },
            t.elapsed().as_secs_f64()
        );
        drop(hog_c);
        assert!(!old_rule, "phase C fitted without recycling: not exercised");
        c.expect("the SP1 proof of phase C");
        assert_ne!(
            r0_after, r0_pid,
            "the idle RISC Zero worker was not recycled"
        );
    }
    // --- A. No SP1 server start in the background during a RISC Zero proof ----------------------
    let fib = fib_n.to_le_bytes();
    let (a_max, a_marker, a_proof, a_end) = std::thread::scope(|s| {
        let proof = s.spawn(|| {
            let t = Instant::now();
            let r = pool.prove(RISC0, &risc0_elf, &fib, None, budget, None);
            (r, t.elapsed(), Instant::now())
        });
        let t = Instant::now();
        while !busy.exists() {
            assert!(t.elapsed() < Duration::from_secs(30), "no busy marker");
            std::thread::sleep(Duration::from_millis(50));
        }
        let marker = coexist::read(&busy, Kind::Busy, coexist::now_unix());
        // The SP1 warm-up retires the server and asks for a new one at once.
        let w = Instant::now();
        let warm = pool.warm_up("sp1", Duration::from_secs(300));
        eprintln!(
            "RESULT A: SP1 warm-up during the RISC Zero proof: {warm:?} in {:.1}s",
            w.elapsed().as_secs_f64()
        );
        let mut max = 0u64;
        let mut started_during = false;
        while !proof.is_finished() {
            max = max.max(sp1_held());
            started_during |= starting.exists() && busy.exists();
            std::thread::sleep(Duration::from_millis(250));
        }
        let (r, took, end) = proof.join().unwrap();
        eprintln!(
            "RESULT A: RISC Zero fib({fib_n}) {} in {:.1}s; SP1 group max {} while it ran after \
             the warm-up; a server start during it: {started_during}",
            if r.is_ok() { "proved" } else { "FAILED" },
            took.as_secs_f64(),
            gib(max)
        );
        assert!(
            !started_during,
            "an SP1 server start ran during the RISC Zero proof"
        );
        (max, marker, r, end)
    });
    a_proof.expect("the RISC Zero proof of phase A");
    let m = a_marker.expect("a busy marker during the RISC Zero proof");
    assert_eq!(m.what, RISC0);
    assert!(!busy.exists(), "the busy marker outlived the proof");
    assert!(
        a_max < 2 << 30,
        "the SP1 group held {} during the RISC Zero proof",
        gib(a_max)
    );
    // The deferred start follows the proof's end (it may be refused at once by ZS3's rule when the
    // memory is still short: the worker log says which; `RESULT` only reports what was seen here).
    let t = Instant::now();
    let mut seen = false;
    while !seen && t.elapsed() < Duration::from_secs(30) {
        seen = starting.exists() || sp1_held() >= 6 << 30;
        std::thread::sleep(Duration::from_millis(10));
    }
    eprintln!(
        "RESULT A: after the RISC Zero proof ended: a deferred SP1 server start {} ({:.1}s after)",
        if seen {
            "seen"
        } else {
            "not seen here (see the worker log)"
        },
        a_end.elapsed().as_secs_f64()
    );

    // A2. The SP1 adaptation gives way during the RISC Zero proof (it may pause); a pause that an
    // idle RISC Zero worker's memory keeps is what the claim gate's call ends (called here as the
    // claim loop does, every 5 s, while SP1 jobs wait).
    let t = Instant::now();
    let mut reclaimed = None;
    while !(sp1_held() > 6 << 30 && !starting.exists()) && t.elapsed() < Duration::from_secs(150) {
        if reclaimed.is_none() {
            reclaimed = pool.make_room_for_paused_sp1();
            if let Some(done) = &reclaimed {
                eprintln!("RESULT A2: after {:.0}s: {done}", t.elapsed().as_secs_f64());
            }
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    eprintln!(
        "RESULT A2: {:.0}s after the RISC Zero proof: SP1 group {} (prewarmed again: {}); \
         recycled for the paused SP1: {}; RISC Zero worker holds {}; {} available",
        a_end.elapsed().as_secs_f64(),
        gib(sp1_held()),
        sp1_held() > 6 << 30,
        reclaimed.is_some(),
        gib(pool.current_host_bytes_for_slot(RISC0).unwrap_or(0)),
        gib(memory::mem_available_bytes().unwrap_or(0))
    );

    // --- D. A pause that only idle RISC Zero memory keeps is ended by the claim gate's recycle --
    // A hog leaves the SP1 server too little (it pauses and ends its server), but less short than
    // the idle RISC Zero worker holds; the claim gate's call (every 5 s here) recycles that worker
    // once the pause has lasted 60 s.
    let r0_held = pool.current_host_bytes_for_slot(RISC0).unwrap_or(0);
    let held_d = sp1_held();
    // 2^27's table figure at this budget (20.25 GiB + the worker's 0.25), the 3 GiB reserve and the
    // adaptation's 1 GiB margin: what `make_room_for_paused_sp1` asks of the free figure.
    let need = (82u64 << 30) / 4 + reserve + (1 << 30);
    let avail = memory::mem_available_bytes().unwrap();
    // The worker reads free + inactive (Mach), the dispatcher free + file-backed + purgeable: the
    // hog must make the first too short for 2^27 (23.47 GiB with the own server counted) and keep
    // the second within what the RISC Zero worker gives back.
    let sysctl = |n: &str| -> u64 {
        let o = std::process::Command::new("sysctl")
            .args(["-n", n])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout)
            .trim()
            .parse()
            .unwrap_or(0)
    };
    let page = sysctl("vm.pagesize");
    let fi = (sysctl("vm.page_free_count") + sysctl("vm.page_inactive_count")) * page;
    let pause_hog = (fi + held_d).saturating_sub(90 << 28); // 22.5 GiB usable for the worker
    let short_hog = (avail + held_d).saturating_sub(need.saturating_sub(r0_held / 2));
    let hog_bytes = pause_hog.max(short_hog);
    let max_hog = (avail + held_d + r0_held).saturating_sub(need + (1 << 29));
    eprintln!(
        "RESULT D: setup: worker figure {}, dispatcher figure {}, SP1 {}, RISC Zero {}; hog {} \
         (at most {})",
        gib(fi),
        gib(avail),
        gib(held_d),
        gib(r0_held),
        gib(hog_bytes),
        gib(max_hog)
    );
    if r0_held < 2 << 30 || held_d < 4 << 30 || hog_bytes > max_hog {
        eprintln!("RESULT D: SKIPPED: these figures leave no hog size that exercises it");
    } else {
        let hog_d = Hog::start(&hog_script, hog_bytes, &out.join("hog-d.jsonl"));
        let r0_pid = pool.worker_pid(RISC0).unwrap_or(0);
        let t = Instant::now();
        let mut reclaimed = None;
        let mut paused_seen = None;
        while t.elapsed() < Duration::from_secs(240)
            && reclaimed.is_none()
            && (paused_seen.is_some() || t.elapsed() < Duration::from_secs(90))
        {
            if paused_seen.is_none() && pool.sp1_metal_paused("sp1").is_some() {
                paused_seen = Some(t.elapsed());
            }
            reclaimed = pool.make_room_for_paused_sp1();
            std::thread::sleep(Duration::from_secs(5));
        }
        let r0_after = pool.worker_pid(RISC0).unwrap_or(0);
        eprintln!(
            "RESULT D: hog {}; SP1 paused after {:?}; recycle after {:.0}s: {reclaimed:?}; RISC \
             Zero worker pid {r0_pid} -> {r0_after}",
            gib(hog_bytes),
            paused_seen,
            t.elapsed().as_secs_f64()
        );
        // Whether the pause then ends (2^27 fitting with the margin for 60 s, by the worker's own
        // figure) is reported, not required: the two figures differ by a GiB or two.
        let t = Instant::now();
        while reclaimed.is_some() && t.elapsed() < Duration::from_secs(100) && sp1_held() < 6 << 30
        {
            std::thread::sleep(Duration::from_secs(5));
        }
        eprintln!(
            "RESULT D: {:.0}s later the SP1 group holds {} (resumed: {})",
            t.elapsed().as_secs_f64(),
            gib(sp1_held()),
            sp1_held() >= 6 << 30
        );
        drop(hog_d);
        // The hog cannot always be sized to pause SP1 and leave the RISC Zero worker's memory
        // enough (the two figures move differently on this Mac): then D is reported as not
        // exercised (`plan_paused_sp1_reclaim`'s unit test covers its rule).
        if paused_seen.is_none() {
            eprintln!("RESULT D: NOT EXERCISED: SP1 did not pause under this hog");
        } else {
            assert!(
                reclaimed.is_some(),
                "the idle RISC Zero worker keeping SP1 paused was not recycled"
            );
            assert_ne!(r0_after, r0_pid);
        }
    }
    pool.shutdown_all();
}
