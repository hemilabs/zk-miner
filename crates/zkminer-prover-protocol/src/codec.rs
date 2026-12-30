//! Length-prefixed bincode codec for worker IPC.
//!
//! Wire format: `[4-byte BE length][bincode payload]`
//! Max frame size: 256 MB (see [`MAX_FRAME_SIZE`]).

use serde::{de::DeserializeOwned, Serialize};
use std::io::{Read, Write};

use crate::types::MAX_FRAME_SIZE;

/// Errors from the framing codec.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("bincode error: {0}")]
    Bincode(#[from] bincode::Error),
    #[error("frame too large: {size} bytes (max {MAX_FRAME_SIZE})")]
    FrameTooLarge { size: u32 },
    #[error("unexpected EOF")]
    UnexpectedEof,
}

/// Write a length-prefixed bincode message. Always flushes to prevent deadlocks.
pub fn write_message<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), FrameError> {
    let payload = bincode::serialize(msg)?;
    let len = payload.len() as u32;
    if len > MAX_FRAME_SIZE {
        return Err(FrameError::FrameTooLarge { size: len });
    }
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Read a length-prefixed bincode message.
pub fn read_message<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, FrameError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(FrameError::UnexpectedEof);
        }
        Err(e) => return Err(FrameError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_FRAME_SIZE {
        return Err(FrameError::FrameTooLarge { size: len });
    }
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload)?;
    let msg = bincode::deserialize(&payload)?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{WorkerCommand, WorkerResponse, PROTOCOL_VERSION};
    use std::io::Cursor;

    #[test]
    fn round_trip_command() {
        let cmd = WorkerCommand::Hello {
            protocol_version: PROTOCOL_VERSION,
        };
        let mut buf = Vec::new();
        write_message(&mut buf, &cmd).unwrap();

        let mut cursor = Cursor::new(buf);
        let decoded: WorkerCommand = read_message(&mut cursor).unwrap();
        match decoded {
            WorkerCommand::Hello { protocol_version } => {
                assert_eq!(protocol_version, PROTOCOL_VERSION);
            }
            _ => panic!("wrong variant"),
        }
    }

    /// `wrap_secs` must survive the wire both measured and unmeasured.
    ///
    /// The codec is bincode, which is positional and cannot skip a field: a
    /// `#[serde(skip_serializing_if = "Option::is_none")]` — the natural way to keep JSON tidy —
    /// would make an unmeasured entry encode one field short and garble everything after it.
    #[test]
    fn a_benchmark_entry_round_trips_with_and_without_a_wrap() {
        for wrap in [Some(55.25), None] {
            let entry = crate::types::BenchmarkEntry {
                program_name: "chacha-mix".to_string(),
                prover_backend: "sp1".to_string(),
                cycles: 32_484_958,
                duration_secs: 8.5,
                throughput: 32_484_958.0 / 8.5,
                weight: 0.20,
                precompile: false,
                wrap_secs: wrap,
                power_state: None,
            };
            let resp = WorkerResponse::BenchmarkResult {
                results: vec![entry.clone(), entry],
            };
            let mut buf = Vec::new();
            write_message(&mut buf, &resp).unwrap();
            let decoded: WorkerResponse = read_message(&mut Cursor::new(buf)).unwrap();
            match decoded {
                WorkerResponse::BenchmarkResult { results } => {
                    assert_eq!(results.len(), 2);
                    for r in results {
                        assert_eq!(r.wrap_secs, wrap);
                        assert_eq!(r.duration_secs, 8.5, "a field after it must not shift");
                    }
                }
                _ => panic!("wrong variant"),
            }
        }
    }

    /// Why `PROTOCOL_VERSION` had to move when `wrap_secs` was added: a v3 worker's entry is one field
    /// short under bincode, so without the bump it would reach the decoder and fail mid-benchmark
    /// instead of being refused cleanly at the handshake.
    #[test]
    fn a_v3_benchmark_entry_does_not_decode_as_v4() {
        #[derive(serde::Serialize)]
        struct V3Entry {
            program_name: String,
            prover_backend: String,
            cycles: u64,
            duration_secs: f64,
            throughput: f64,
            weight: f64,
            precompile: bool,
        }
        let bytes = bincode::serialize(&V3Entry {
            program_name: "fibonacci".to_string(),
            prover_backend: "risc0".to_string(),
            cycles: 32_768,
            duration_secs: 0.42,
            throughput: 78_000.0,
            weight: 0.10,
            precompile: false,
        })
        .unwrap();
        assert!(
            bincode::deserialize::<crate::types::BenchmarkEntry>(&bytes).is_err(),
            "a v3 entry must NOT silently decode as v4; if it ever does, the version bump is moot"
        );
        const { assert!(PROTOCOL_VERSION >= 4) };
    }

    fn v12_entry(
        power_state: Option<crate::types::BenchPowerState>,
    ) -> crate::types::BenchmarkEntry {
        crate::types::BenchmarkEntry {
            program_name: "memory-merkle".to_string(),
            prover_backend: "risc0".to_string(),
            cycles: 6_291_456,
            duration_secs: 8.7,
            throughput: 6_291_456.0 / 8.7,
            weight: 0.15,
            precompile: true,
            wrap_secs: Some(1.5),
            power_state,
        }
    }

    /// v12: `power_state` round-trips in every shape (unread, all unknown, full, reduced), in a
    /// progress frame and a final result, and no field before it moves.
    #[test]
    fn a_benchmark_entry_carries_its_power_state() {
        use crate::types::BenchPowerState;
        let full = BenchPowerState {
            low_power_mode: Some(false),
            on_battery: Some(false),
            thermal: Some(0),
        };
        let lpm = BenchPowerState {
            low_power_mode: Some(true),
            ..full
        };
        for ps in [
            None,
            Some(BenchPowerState::default()),
            Some(full),
            Some(lpm),
        ] {
            let mut buf = Vec::new();
            write_message(
                &mut buf,
                &WorkerResponse::BenchmarkProgress {
                    entry: v12_entry(ps),
                    program_index: 5,
                    total_programs: 6,
                },
            )
            .unwrap();
            write_message(
                &mut buf,
                &WorkerResponse::BenchmarkResult {
                    results: vec![v12_entry(ps), v12_entry(None)],
                },
            )
            .unwrap();
            let mut c = Cursor::new(buf);
            match read_message::<_, WorkerResponse>(&mut c).unwrap() {
                WorkerResponse::BenchmarkProgress {
                    entry,
                    program_index,
                    total_programs,
                } => {
                    assert_eq!(entry.power_state, ps);
                    assert_eq!(
                        entry.wrap_secs,
                        Some(1.5),
                        "a field before it must not shift"
                    );
                    assert_eq!((program_index, total_programs), (5, 6));
                }
                other => panic!("wrong variant: {other:?}"),
            }
            match read_message::<_, WorkerResponse>(&mut c).unwrap() {
                WorkerResponse::BenchmarkResult { results } => {
                    assert_eq!(results[0].power_state, ps);
                    assert_eq!(results[1].power_state, None);
                    assert_eq!(results[1].duration_secs, 8.7);
                }
                other => panic!("wrong variant: {other:?}"),
            }
        }
        assert_eq!(lpm.reduced().as_deref(), Some("Low Power Mode"));
        assert_eq!(full.reduced(), None);
        assert_eq!(
            BenchPowerState::default().reduced(),
            None,
            "unknown is not reduced"
        );
        const _: () = assert!(PROTOCOL_VERSION >= 12);
    }

    /// The old-version side of v12: a v11 worker's entry (no `power_state`) does not decode as a
    /// v12 one, alone or inside its progress frame, so it can only be refused, never misread. What
    /// a v11 worker sends first, its `HelloAck`, still decodes, which is what lets the host read its
    /// version and refuse it at the handshake (`worker.rs`: "Protocol version mismatch").
    #[test]
    fn a_v11_benchmark_entry_does_not_decode_as_v12_but_its_hello_does() {
        #[derive(serde::Serialize)]
        struct V11Entry {
            program_name: String,
            prover_backend: String,
            cycles: u64,
            duration_secs: f64,
            throughput: f64,
            weight: f64,
            precompile: bool,
            wrap_secs: Option<f64>,
        }
        #[derive(serde::Serialize)]
        enum V11Response {
            #[allow(dead_code)]
            HelloAck {
                protocol_version: u32,
                backend: String,
                sdk_version: String,
                worker_version: String,
            },
            #[allow(dead_code)]
            CapabilitiesReport {
                backend: String,
                version: String,
                supported_benchmarks: Vec<String>,
                gpu_available: bool,
                gpu_name: Option<String>,
            },
            #[allow(dead_code)]
            BenchmarkResult { results: Vec<V11Entry> },
            BenchmarkProgress {
                entry: V11Entry,
                program_index: u32,
                total_programs: u32,
            },
        }
        let v11 = || V11Entry {
            program_name: "fibonacci".to_string(),
            prover_backend: "risc0".to_string(),
            cycles: 1 << 20,
            duration_secs: 2.0,
            throughput: (1u64 << 20) as f64 / 2.0,
            weight: 0.1,
            precompile: false,
            wrap_secs: Some(1.4),
        };
        let bytes = bincode::serialize(&v11()).unwrap();
        assert!(
            bincode::deserialize::<crate::types::BenchmarkEntry>(&bytes).is_err(),
            "a v11 entry must NOT silently decode as v12"
        );
        // The last program's progress frame is the case that could have been misread: nothing
        // follows it in the frame for the missing field to swallow.
        let progress = bincode::serialize(&V11Response::BenchmarkProgress {
            entry: v11(),
            program_index: 6,
            total_programs: 6,
        })
        .unwrap();
        let mut framed = (progress.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&progress);
        assert!(read_message::<_, WorkerResponse>(&mut Cursor::new(framed)).is_err());
        // A v11 HelloAck is unchanged in v12.
        let hello = bincode::serialize(&V11Response::HelloAck {
            protocol_version: 11,
            backend: "risc0".to_string(),
            sdk_version: "risc0-zkvm 3.0.5".to_string(),
            worker_version: "0.1.0".to_string(),
        })
        .unwrap();
        let mut framed = (hello.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&hello);
        match read_message::<_, WorkerResponse>(&mut Cursor::new(framed)).unwrap() {
            WorkerResponse::HelloAck {
                protocol_version, ..
            } => assert_eq!(protocol_version, 11),
            other => panic!("wrong variant: {other:?}"),
        }
        assert_ne!(
            PROTOCOL_VERSION, 11,
            "the bump is what refuses the v11 worker"
        );
    }

    /// v14 (W10-INT): GitHub main's v13 (`Benchmark { programs }`, the public `sys_rand` rule) and
    /// the macOS beta's v13 (`BenchmarkEntry.power_state`, risc0 3.1) are two different wires. A
    /// worker of either still answers a decodable `HelloAck`, and the exact version check refuses it.
    /// v17 (W11-ON37): the same for the beta's own 14 (no witness fields) and main's 14-16 (no
    /// `power_state`): every one of them is a different wire from 17. v18: the beta's 17 and
    /// max/usability's 17 (`Benchmark.po2`, `ProveStage`) are two different wires from 18. v23:
    /// a v22 worker speaks the same wire, and is refused for what it may read once confined (all
    /// of its own directory, where a v23 worker reads only what is shipped beside it). v24: a v23
    /// worker cannot read `Devices`, and is refused at its handshake, before it is asked. v25: a
    /// v24 worker sends no `JobUnprovable` / `CardFault` and reads no `Execute::sp1_check`. v26: a
    /// v25 worker runs the precompile check inside every measurement, past the memory the host now
    /// charges one, and cannot read `Sp1DeepCheck`.
    #[test]
    fn a_worker_of_either_v13_is_refused() {
        assert_eq!(PROTOCOL_VERSION, 26);
        for version in [13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25] {
            let hello = bincode::serialize(&WorkerResponse::HelloAck {
                protocol_version: version,
                backend: "risc0".to_string(),
                sdk_version: "risc0-zkvm 3.1.0".to_string(),
                worker_version: "0.1.0".to_string(),
            })
            .unwrap();
            let mut framed = (hello.len() as u32).to_be_bytes().to_vec();
            framed.extend_from_slice(&hello);
            match read_message::<_, WorkerResponse>(&mut Cursor::new(framed)).unwrap() {
                WorkerResponse::HelloAck {
                    protocol_version, ..
                } => assert_ne!(protocol_version, PROTOCOL_VERSION),
                other => panic!("wrong variant: {other:?}"),
            }
        }
    }

    /// v26: the deep check travels whole, appended after `Devices` (every earlier variant keeps its
    /// bincode index), and a measurement's summary carries its prediction.
    #[test]
    fn the_deep_check_frames_round_trip() {
        use crate::sp1_check::{DeepPrediction, Sp1DeepCheckRequest};
        let request = Sp1DeepCheckRequest {
            precompile_check: true,
            full_check_cpu_secs: 150,
            full_check_records: 1,
            ..Default::default()
        };
        let cmd = WorkerCommand::Sp1DeepCheck {
            request_id: 7,
            elf: vec![1, 2],
            input_data: vec![3],
            request: request.clone(),
        };
        let devices = bincode::serialize(&WorkerCommand::Devices).unwrap();
        let deep = bincode::serialize(&cmd).unwrap();
        let index = |b: &[u8]| u32::from_le_bytes(b[..4].try_into().unwrap());
        assert_eq!(index(&deep), index(&devices) + 1);
        let mut buf = Vec::new();
        write_message(&mut buf, &cmd).unwrap();
        match read_message::<_, WorkerCommand>(&mut Cursor::new(buf)).unwrap() {
            WorkerCommand::Sp1DeepCheck {
                request_id,
                elf,
                input_data,
                request: got,
            } => {
                assert_eq!((request_id, elf, input_data), (7, vec![1, 2], vec![3]));
                assert_eq!(got, request);
            }
            other => panic!("{other:?}"),
        }
        let prediction = DeepPrediction {
            precompile_events: 10,
            checked_precompile_events: 4,
            full_check_tier: 402_653_184,
            full_check_cpu_secs: 12.5,
            full_check_record_bytes: 1 << 30,
        };
        let bytes = bincode::serialize(&Some(prediction)).unwrap();
        assert_eq!(
            bincode::deserialize::<Option<DeepPrediction>>(&bytes).unwrap(),
            Some(prediction)
        );
    }

    /// v24: `Devices` and its answer travel whole, the answer's "could not be asked" included, and
    /// both are appended: every earlier variant keeps its bincode index.
    #[test]
    fn the_devices_frames_round_trip() {
        let mut buf = Vec::new();
        write_message(&mut buf, &WorkerCommand::Devices).unwrap();
        assert!(matches!(
            read_message::<_, WorkerCommand>(&mut Cursor::new(buf)).unwrap(),
            WorkerCommand::Devices
        ));
        for seen in [
            Ok(vec!["0000:01:00.0".to_string()]),
            Ok(Vec::new()),
            Err("cannot load the CUDA driver (nvcuda.dll)".to_string()),
        ] {
            let mut buf = Vec::new();
            write_message(&mut buf, &WorkerResponse::Devices { seen: seen.clone() }).unwrap();
            match read_message::<_, WorkerResponse>(&mut Cursor::new(buf)).unwrap() {
                WorkerResponse::Devices { seen: got } => assert_eq!(got, seen),
                other => panic!("wrong variant: {other:?}"),
            }
        }
        // Appended: the first variants keep index 0.
        let hello = bincode::serialize(&WorkerCommand::Hello {
            protocol_version: PROTOCOL_VERSION,
        })
        .unwrap();
        assert_eq!(&hello[..4], &0u32.to_le_bytes());
    }

    /// v13 (P31-19, risc0 3.1): a v12 worker proves risc0 3.0 receipts, which no 3.1 seal selector
    /// verifies; its HelloAck still decodes, and the version check (and the sdk check) refuse it.
    #[test]
    fn a_risc0_3_0_worker_is_refused() {
        const _: () = assert!(PROTOCOL_VERSION >= 13);
        let hello = bincode::serialize(&WorkerResponse::HelloAck {
            protocol_version: 12,
            backend: "risc0".to_string(),
            sdk_version: "risc0-zkvm 3.0.5".to_string(),
            worker_version: "0.1.0".to_string(),
        })
        .unwrap();
        let mut framed = (hello.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&hello);
        match read_message::<_, WorkerResponse>(&mut Cursor::new(framed)).unwrap() {
            WorkerResponse::HelloAck {
                protocol_version,
                sdk_version,
                ..
            } => {
                assert_ne!(protocol_version, PROTOCOL_VERSION);
                assert!(crate::types::risc0_sdk_mismatch(&sdk_version).is_some());
            }
            other => panic!("wrong variant: {other:?}"),
        }
        use crate::types::risc0_sdk_mismatch as m;
        assert_eq!(m("risc0-zkvm 3.2.0"), None);
        assert_eq!(m("risc0-zkvm 3.2.7"), None);
        assert!(m("risc0-zkvm 3.0.6").is_some());
        assert!(m("risc0-zkvm 3.1.0").is_some());
        assert!(m("risc0-zkvm 3.3.0").is_some());
        assert!(m("risc0-zkvm 31.0").is_some());
        assert!(m("risc0-zkvm garbage").is_some());
        // Not risc0 proofs: SP1, OpenVM, the test mock.
        assert_eq!(m("sp1-sdk v5.0.0"), None);
        assert_eq!(m("openvm-sdk 1.5.0-rc.1"), None);
        assert_eq!(m("mock 0.1.0"), None);
    }

    /// v21 (risc0 3.2, GHSA-2hwm-f3w3-mqh4): a v20 worker proves risc0 3.1 receipts, which the 3.2
    /// verifiers (selector 0x2f34b762, the new control root) reject; its HelloAck still decodes, and
    /// the version check and the sdk check each refuse it.
    #[test]
    fn a_risc0_3_1_worker_is_refused() {
        const _: () = assert!(PROTOCOL_VERSION >= 21);
        assert_eq!(crate::types::RISC0_ZKVM_MAJOR_MINOR, "3.2");
        let hello = bincode::serialize(&WorkerResponse::HelloAck {
            protocol_version: 20,
            backend: "risc0".to_string(),
            sdk_version: "risc0-zkvm 3.1.0".to_string(),
            worker_version: "0.1.0".to_string(),
        })
        .unwrap();
        let mut framed = (hello.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&hello);
        match read_message::<_, WorkerResponse>(&mut Cursor::new(framed)).unwrap() {
            WorkerResponse::HelloAck {
                protocol_version,
                sdk_version,
                ..
            } => {
                assert_ne!(protocol_version, PROTOCOL_VERSION);
                let why = crate::types::risc0_sdk_mismatch(&sdk_version).expect("refused");
                assert!(why.contains("3.1.0") && why.contains("3.2"), "{why}");
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn the_worse_power_reading_wins() {
        use crate::types::BenchPowerState as P;
        let full = P {
            low_power_mode: Some(false),
            on_battery: Some(false),
            thermal: Some(1),
        };
        let hot = P {
            thermal: Some(2),
            ..full
        };
        assert_eq!(full.merge(hot), hot);
        assert_eq!(hot.merge(full), hot);
        assert_eq!(hot.reduced().as_deref(), Some("thermal serious"));
        assert_eq!(full.reduced(), None, "fair is normal under load");
        let battery = P {
            on_battery: Some(true),
            ..P::default()
        };
        let m = full.merge(battery);
        assert_eq!(
            (m.low_power_mode, m.on_battery, m.thermal),
            (Some(false), Some(true), Some(1))
        );
        assert_eq!(P::default().merge(P::default()), P::default());
        let crit = P {
            thermal: Some(3),
            low_power_mode: Some(true),
            on_battery: Some(true),
        };
        assert_eq!(
            crit.reduced().as_deref(),
            Some("Low Power Mode, on battery, thermal critical")
        );
    }

    /// v5 added `Warmup` / `WarmupDone`, appended so no older variant's index moved.
    #[test]
    fn warmup_round_trips() {
        let mut buf = Vec::new();
        write_message(&mut buf, &WorkerCommand::Warmup { request_id: 7 }).unwrap();
        match read_message::<_, WorkerCommand>(&mut Cursor::new(buf)).unwrap() {
            WorkerCommand::Warmup { request_id } => assert_eq!(request_id, 7),
            other => panic!("wrong variant: {other:?}"),
        }
        let resp = WorkerResponse::WarmupDone {
            request_id: 7,
            summary: "groth16 artifacts present".to_string(),
            groth16_helper: true,
        };
        let mut buf = Vec::new();
        write_message(&mut buf, &resp).unwrap();
        match read_message::<_, WorkerResponse>(&mut Cursor::new(buf)).unwrap() {
            WorkerResponse::WarmupDone {
                request_id,
                summary,
                groth16_helper,
            } => {
                assert_eq!(
                    (request_id, summary.as_str(), groth16_helper),
                    (7, "groth16 artifacts present", true)
                );
            }
            other => panic!("wrong variant: {other:?}"),
        }
        const _: () = assert!(PROTOCOL_VERSION >= 5);
    }

    /// v11 added `ProgramId` / `ProgramIdResult`, appended so no older variant's bincode index moved:
    /// a co-built host and worker agree either way, but the indices below are what a v10 frame used.
    #[test]
    fn program_id_round_trips_and_moves_no_older_variant() {
        let mut buf = Vec::new();
        let elf = vec![0x7f, b'E', b'L', b'F', 1, 2, 3];
        write_message(
            &mut buf,
            &WorkerCommand::ProgramId {
                request_id: 9,
                elf: elf.clone(),
            },
        )
        .unwrap();
        // Frame: 4-byte big-endian length, then bincode's u32 little-endian variant index.
        assert_eq!(
            &buf[4..8],
            &9u32.to_le_bytes(),
            "ProgramId is the 10th command"
        );
        match read_message::<_, WorkerCommand>(&mut Cursor::new(buf)).unwrap() {
            WorkerCommand::ProgramId { request_id, elf: e } => {
                assert_eq!((request_id, e), (9, elf));
            }
            other => panic!("wrong variant: {other:?}"),
        }

        let id: [u8; 32] = std::array::from_fn(|i| i as u8);
        let mut buf = Vec::new();
        write_message(
            &mut buf,
            &WorkerResponse::ProgramIdResult {
                request_id: 9,
                program_id: id,
                duration_secs: 1.5,
            },
        )
        .unwrap();
        assert_eq!(
            &buf[4..8],
            &11u32.to_le_bytes(),
            "ProgramIdResult is the 12th response"
        );
        match read_message::<_, WorkerResponse>(&mut Cursor::new(buf)).unwrap() {
            WorkerResponse::ProgramIdResult {
                request_id,
                program_id,
                duration_secs,
            } => assert_eq!((request_id, program_id, duration_secs), (9, id, 1.5)),
            other => panic!("wrong variant: {other:?}"),
        }

        // The variants a v10 peer knew keep their indices.
        let index = |cmd: &WorkerCommand| {
            let mut b = Vec::new();
            write_message(&mut b, cmd).unwrap();
            u32::from_le_bytes(b[4..8].try_into().unwrap())
        };
        assert_eq!(
            index(&WorkerCommand::Execute {
                request_id: 1,
                elf: vec![],
                input_data: vec![],
                program_id: None,
                po2: None,
                sp1_check: None,
            }),
            4
        );
        assert_eq!(index(&WorkerCommand::Warmup { request_id: 1 }), 8);
        const _: () = assert!(PROTOCOL_VERSION >= 11);
    }

    /// v11 also gave `ExecuteResult` its last field, `host_entropy_reads`: every value round-trips,
    /// `None` included (an unknown count, which a reader must not take for zero), and the fields
    /// before it keep their places.
    #[test]
    fn an_execute_result_carries_its_host_entropy_reads() {
        for reads in [None, Some(0), Some(1), Some(u64::MAX)] {
            let mut buf = Vec::new();
            write_message(
                &mut buf,
                &WorkerResponse::ExecuteResult {
                    request_id: 3,
                    cycles: 1 << 20,
                    duration_secs: 0.5,
                    journal_len: 2,
                    peak_host_bytes: 7,
                    journal: Some(vec![0xab, 0xcd]),
                    host_entropy_reads: reads,
                    user_cycles: reads.map(|r| r ^ 1),
                    keccak_cycles: reads,
                    sp1_check: None,
                },
            )
            .unwrap();
            match read_message::<_, WorkerResponse>(&mut Cursor::new(buf)).unwrap() {
                WorkerResponse::ExecuteResult {
                    request_id,
                    cycles,
                    journal_len,
                    peak_host_bytes,
                    journal,
                    host_entropy_reads,
                    user_cycles,
                    keccak_cycles,
                    ..
                } => {
                    assert_eq!(
                        (request_id, cycles, journal_len, peak_host_bytes),
                        (3, 1 << 20, 2, 7)
                    );
                    assert_eq!(journal.as_deref(), Some(&[0xab, 0xcd][..]));
                    assert_eq!(host_entropy_reads, reads);
                    assert_eq!(user_cycles, reads.map(|r| r ^ 1));
                    assert_eq!(keccak_cycles, reads);
                }
                other => panic!("wrong variant: {other:?}"),
            }
        }
        const _: () = assert!(PROTOCOL_VERSION >= 11);
    }

    fn witness() -> crate::types::WitnessProve {
        crate::types::WitnessProve {
            input_path: "/retention/job/v1/w.bin".to_string(),
            prefix: (0..64).collect(),
            input_sha256: [0x11; 32],
            w_len: 1 << 20,
            expect_journal_sha256: [0x22; 32],
            segment_dir: "/segments/risc0-cuda-0".to_string(),
            proof_nonce: None,
            max_cycles: None,
        }
    }

    /// v22 appended `proof_nonce` and the SP1 cap `max_cycles` to `WitnessProve`: they round-trip,
    /// and a v21 `WitnessProve` (two fields short) no longer decodes as the last field of a `Prove`,
    /// which is why the version moved.
    #[test]
    fn a_witness_proof_nonce_round_trips_and_appends_last() {
        const _: () = assert!(PROTOCOL_VERSION >= 22);
        let with_nonce = crate::types::WitnessProve {
            prefix: Vec::new(),
            proof_nonce: Some([1, 2, 3, 0x3fff_ffff]),
            max_cycles: Some(3 << 30),
            ..witness()
        };
        let prove = |w: crate::types::WitnessProve| WorkerCommand::Prove {
            request_id: 9,
            elf: vec![1],
            input_data: vec![],
            po2: None,
            program_id: None,
            witness: Some(Box::new(w)),
            measured: None,
            output: Default::default(),
        };
        for w in [witness(), with_nonce.clone()] {
            let mut buf = Vec::new();
            write_message(&mut buf, &prove(w.clone())).unwrap();
            match read_message::<_, WorkerCommand>(&mut Cursor::new(buf)).unwrap() {
                WorkerCommand::Prove { witness, .. } => assert_eq!(witness.as_deref(), Some(&w)),
                other => panic!("wrong variant: {other:?}"),
            }
        }
        // The v22 frame is the v21 one with the nonce after `segment_dir`.
        let v22 = bincode::serialize(&with_nonce).unwrap();
        #[derive(serde::Serialize)]
        struct V21WitnessProve {
            input_path: String,
            prefix: Vec<u8>,
            input_sha256: [u8; 32],
            w_len: u64,
            expect_journal_sha256: [u8; 32],
            segment_dir: String,
        }
        let w = witness();
        let v21 = bincode::serialize(&V21WitnessProve {
            input_path: w.input_path,
            prefix: Vec::new(),
            input_sha256: w.input_sha256,
            w_len: w.w_len,
            expect_journal_sha256: w.expect_journal_sha256,
            segment_dir: w.segment_dir,
        })
        .unwrap();
        assert_eq!(&v22[..v21.len()], &v21[..]);
        assert!(bincode::deserialize::<crate::types::WitnessProve>(&v21).is_err());
    }

    /// v14 appended `witness` to `Prove`: it round-trips both ways, the fields before it keep their
    /// places (a `None` frame is a v13 frame plus one byte), and a v13 frame no longer decodes, which
    /// is why the version moved.
    #[test]
    fn a_witness_prove_round_trips_and_appends_last() {
        use crate::types::WitnessProve;
        for w in [None, Some(witness())] {
            let cmd = WorkerCommand::Prove {
                request_id: 5,
                elf: vec![0x7f, b'E'],
                input_data: vec![],
                po2: Some(19),
                program_id: Some([3u8; 32]),
                witness: w.clone().map(Box::new),
                measured: None,
                output: Default::default(),
            };
            let mut buf = Vec::new();
            write_message(&mut buf, &cmd).unwrap();
            assert_eq!(
                &buf[4..8],
                &3u32.to_le_bytes(),
                "Prove is still the 4th command"
            );
            match read_message::<_, WorkerCommand>(&mut Cursor::new(buf)).unwrap() {
                WorkerCommand::Prove {
                    request_id,
                    po2,
                    program_id,
                    witness,
                    ..
                } => {
                    assert_eq!(
                        (request_id, po2, program_id),
                        (5, Some(19), Some([3u8; 32]))
                    );
                    assert_eq!(witness.as_deref(), w.as_ref());
                }
                other => panic!("wrong variant: {other:?}"),
            }
        }

        #[derive(serde::Serialize)]
        enum V13Command {
            _Hello,
            _Capabilities,
            _Benchmark,
            Prove {
                request_id: u64,
                elf: Vec<u8>,
                input_data: Vec<u8>,
                po2: Option<u8>,
                program_id: Option<[u8; 32]>,
            },
        }
        let v13 = bincode::serialize(&V13Command::Prove {
            request_id: 5,
            elf: vec![1],
            input_data: vec![2],
            po2: None,
            program_id: None,
        })
        .unwrap();
        let v14 = bincode::serialize(&WorkerCommand::Prove {
            request_id: 5,
            elf: vec![1],
            input_data: vec![2],
            po2: None,
            program_id: None,
            witness: None,
            measured: None,
            output: Default::default(),
        })
        .unwrap();
        assert_eq!(
            &v14[..v13.len()],
            &v13[..],
            "every earlier field keeps its place"
        );
        assert_eq!(
            &v14[v13.len()..],
            &[0u8, 0u8, 0, 0, 0, 0],
            "and `witness: None` is one trailing byte (and v19's `measured: None` one more, and \
             v20's `output: Groth16` a four-byte variant index)"
        );
        assert!(
            bincode::deserialize::<WorkerCommand>(&v13).is_err(),
            "a v13 Prove must not decode as v14"
        );
        // The struct round-trips on its own too (the dispatcher clones it into the frame).
        let w: WitnessProve =
            bincode::deserialize(&bincode::serialize(&witness()).unwrap()).unwrap();
        assert_eq!(w, witness());
        const _: () = assert!(PROTOCOL_VERSION >= 14);
    }

    /// v19 appended `measured` to `Prove`, after `witness`: it round-trips, every earlier field keeps
    /// its place (`None` is one trailing byte), and a v18 frame no longer decodes.
    #[test]
    fn a_measured_prove_round_trips_and_appends_last() {
        use crate::types::MeasuredRun;
        let run = MeasuredRun {
            journal: vec![1, 2, 3],
            cycles: 50_838_004,
        };
        for m in [None, Some(run.clone())] {
            let cmd = WorkerCommand::Prove {
                request_id: 6,
                elf: vec![0x7f, b'E'],
                input_data: vec![4],
                po2: None,
                program_id: Some([5u8; 32]),
                witness: None,
                measured: m.clone(),
                output: Default::default(),
            };
            let mut buf = Vec::new();
            write_message(&mut buf, &cmd).unwrap();
            match read_message::<_, WorkerCommand>(&mut Cursor::new(buf)).unwrap() {
                WorkerCommand::Prove {
                    request_id,
                    input_data,
                    witness,
                    measured,
                    ..
                } => {
                    assert_eq!((request_id, input_data, witness), (6, vec![4], None));
                    assert_eq!(measured, m);
                }
                other => panic!("wrong variant: {other:?}"),
            }
        }

        #[derive(serde::Serialize)]
        enum V18Command {
            _Hello,
            _Capabilities,
            _Benchmark,
            Prove {
                request_id: u64,
                elf: Vec<u8>,
                input_data: Vec<u8>,
                po2: Option<u8>,
                program_id: Option<[u8; 32]>,
                witness: Option<Box<crate::types::WitnessProve>>,
            },
        }
        let v18 = bincode::serialize(&V18Command::Prove {
            request_id: 6,
            elf: vec![1],
            input_data: vec![2],
            po2: None,
            program_id: None,
            witness: None,
        })
        .unwrap();
        let v19 = bincode::serialize(&WorkerCommand::Prove {
            request_id: 6,
            elf: vec![1],
            input_data: vec![2],
            po2: None,
            program_id: None,
            witness: None,
            measured: None,
            output: Default::default(),
        })
        .unwrap();
        assert_eq!(
            &v19[..v18.len()],
            &v18[..],
            "every earlier field keeps its place"
        );
        assert_eq!(
            &v19[v18.len()..],
            &[0u8, 0, 0, 0, 0],
            "and `measured: None` is one trailing byte (then v20's `output: Groth16`)"
        );
        assert!(
            bincode::deserialize::<WorkerCommand>(&v18).is_err(),
            "a v18 Prove must not decode as v19"
        );
        const _: () = assert!(PROTOCOL_VERSION >= 19);
    }

    /// v20 appended `output` to `Prove` and `succinct` to `ProofResult`, and the CPU unit's
    /// `PqParams`/`Rewrap` commands and their answers after every earlier variant: each round-trips,
    /// every earlier field and variant keeps its place, and a v19 frame no longer decodes.
    #[test]
    fn keccak_stark_fields_and_messages_append_last() {
        use crate::types::OutputKind;
        for output in [
            OutputKind::Groth16,
            OutputKind::KeccakStark,
            OutputKind::Hybrid,
        ] {
            let cmd = WorkerCommand::Prove {
                request_id: 9,
                elf: vec![1],
                input_data: vec![2],
                po2: Some(20),
                program_id: Some([4u8; 32]),
                witness: None,
                measured: None,
                output,
            };
            let mut buf = Vec::new();
            write_message(&mut buf, &cmd).unwrap();
            match read_message::<_, WorkerCommand>(&mut Cursor::new(buf)).unwrap() {
                WorkerCommand::Prove { output: got, .. } => assert_eq!(got, output),
                other => panic!("wrong variant: {other:?}"),
            }
        }
        #[derive(serde::Serialize)]
        enum V19Command {
            _Hello,
            _Capabilities,
            _Benchmark,
            Prove {
                request_id: u64,
                elf: Vec<u8>,
                input_data: Vec<u8>,
                po2: Option<u8>,
                program_id: Option<[u8; 32]>,
                witness: Option<Box<crate::types::WitnessProve>>,
                measured: Option<crate::types::MeasuredRun>,
            },
        }
        let v19 = bincode::serialize(&V19Command::Prove {
            request_id: 9,
            elf: vec![1],
            input_data: vec![2],
            po2: None,
            program_id: None,
            witness: None,
            measured: None,
        })
        .unwrap();
        let v20 = bincode::serialize(&WorkerCommand::Prove {
            request_id: 9,
            elf: vec![1],
            input_data: vec![2],
            po2: None,
            program_id: None,
            witness: None,
            measured: None,
            output: OutputKind::Hybrid,
        })
        .unwrap();
        assert_eq!(
            &v20[..v19.len()],
            &v19[..],
            "every earlier field keeps its place"
        );
        assert_eq!(
            &v20[v19.len()..],
            &2u32.to_le_bytes(),
            "`output` is appended last"
        );
        assert!(
            bincode::deserialize::<WorkerCommand>(&v19).is_err(),
            "a v19 Prove must not decode as v20"
        );

        // `ProofResult.succinct` round-trips, appended last.
        let resp = WorkerResponse::ProofResult {
            request_id: 3,
            journal: vec![7],
            seal: vec![],
            duration_secs: 1.5,
            cycles: 1 << 20,
            succinct: Some(vec![1, 2, 3]),
        };
        let mut buf = Vec::new();
        write_message(&mut buf, &resp).unwrap();
        match read_message::<_, WorkerResponse>(&mut Cursor::new(buf)).unwrap() {
            WorkerResponse::ProofResult { succinct, seal, .. } => {
                assert_eq!(succinct, Some(vec![1, 2, 3]));
                assert!(seal.is_empty());
            }
            other => panic!("wrong variant: {other:?}"),
        }

        // The new commands follow `ProgramId` (index 9) and the new answers `ProveStage` (14).
        let index = |b: &[u8]| u32::from_le_bytes(b[4..8].try_into().unwrap());
        for (cmd, want) in [
            (WorkerCommand::PqParams { request_id: 1 }, 10u32),
            (
                WorkerCommand::Rewrap {
                    request_id: 2,
                    succinct: vec![9; 5],
                    pow_start: 1 << 32,
                },
                11,
            ),
        ] {
            let mut buf = Vec::new();
            write_message(&mut buf, &cmd).unwrap();
            assert_eq!(index(&buf), want, "{cmd:?}");
            let back: WorkerCommand = read_message(&mut Cursor::new(buf)).unwrap();
            assert_eq!(format!("{back:?}"), format!("{cmd:?}"));
        }
        for (resp, want) in [
            (
                WorkerResponse::PqParamsResult {
                    request_id: 1,
                    pq_params: [5; 32],
                },
                15u32,
            ),
            (
                WorkerResponse::RewrapResult {
                    request_id: 2,
                    stark_receipt: vec![1; 9],
                    stage_secs: 50.0,
                    grind_secs: 45.0,
                    grind_on_gpu: true,
                },
                16,
            ),
        ] {
            let mut buf = Vec::new();
            write_message(&mut buf, &resp).unwrap();
            assert_eq!(index(&buf), want, "{resp:?}");
            let back: WorkerResponse = read_message(&mut Cursor::new(buf)).unwrap();
            assert_eq!(format!("{back:?}"), format!("{resp:?}"));
        }
        // The grind messages follow them.
        for (cmd, want) in [
            (
                WorkerCommand::Grind {
                    request_id: 3,
                    state: [7; 32],
                    bits: 32,
                    start: 5 << 32,
                    max_nonces: 1 << 36,
                },
                12u32,
            ),
            (
                WorkerCommand::GrindNonce {
                    request_id: 2,
                    nonce: Some(99),
                },
                13,
            ),
        ] {
            let mut buf = Vec::new();
            write_message(&mut buf, &cmd).unwrap();
            assert_eq!(index(&buf), want, "{cmd:?}");
            let back: WorkerCommand = read_message(&mut Cursor::new(buf)).unwrap();
            assert_eq!(format!("{back:?}"), format!("{cmd:?}"));
        }
        for (resp, want) in [
            (
                WorkerResponse::GrindResult {
                    request_id: 3,
                    nonce: None,
                    attempts: 1 << 36,
                    secs: 20.0,
                },
                17u32,
            ),
            (
                WorkerResponse::GrindNeeded {
                    request_id: 2,
                    state: [8; 32],
                    bits: 32,
                    start: 0,
                },
                18,
            ),
        ] {
            let mut buf = Vec::new();
            write_message(&mut buf, &resp).unwrap();
            assert_eq!(index(&buf), want, "{resp:?}");
            let back: WorkerResponse = read_message(&mut Cursor::new(buf)).unwrap();
            assert_eq!(format!("{back:?}"), format!("{resp:?}"));
        }
        const _: () = assert!(PROTOCOL_VERSION >= 20);
    }

    /// The `PqParamsResult` digest commits to every part and to their boundaries.
    #[test]
    fn pq_params_digest_binds_every_part() {
        use crate::types::pq_params_digest;
        let a = pq_params_digest(&[b"ab", b"c"]);
        assert_eq!(a, pq_params_digest(&[b"ab", b"c"]));
        assert_ne!(a, pq_params_digest(&[b"a", b"bc"]), "boundaries are bound");
        assert_ne!(a, pq_params_digest(&[b"ab", b"d"]));
        assert_ne!(a, pq_params_digest(&[b"ab"]));
    }

    /// v14's `JournalDiverged` is appended after `SetupProgress`, and `InputMismatch` after
    /// `Internal`: no older index moved.
    #[test]
    fn journal_diverged_and_input_mismatch_are_appended() {
        use crate::types::{ErrorKind, GUEST_EXIT_PAUSED};
        let resp = WorkerResponse::JournalDiverged {
            request_id: 8,
            journal: vec![1, 2, 3],
            journal_len: 3,
            journal_sha256: [9u8; 32],
            exit_kind: GUEST_EXIT_PAUSED,
            exit_code: 7,
            cycles: 3 << 20,
        };
        let mut buf = Vec::new();
        write_message(&mut buf, &resp).unwrap();
        assert_eq!(
            &buf[4..8],
            &13u32.to_le_bytes(),
            "JournalDiverged is the 14th response"
        );
        match read_message::<_, WorkerResponse>(&mut Cursor::new(buf)).unwrap() {
            WorkerResponse::JournalDiverged {
                request_id,
                journal,
                journal_len,
                journal_sha256,
                exit_kind,
                exit_code,
                cycles,
            } => {
                assert_eq!((request_id, journal, journal_len), (8, vec![1, 2, 3], 3));
                assert_eq!(journal_sha256, [9u8; 32]);
                assert_eq!(
                    (exit_kind, exit_code, cycles),
                    (GUEST_EXIT_PAUSED, 7, 3 << 20)
                );
            }
            other => panic!("wrong variant: {other:?}"),
        }
        let index = |resp: &WorkerResponse| {
            let mut b = Vec::new();
            write_message(&mut b, resp).unwrap();
            u32::from_le_bytes(b[4..8].try_into().unwrap())
        };
        assert_eq!(
            index(&WorkerResponse::SetupProgress {
                request_id: 1,
                status: String::new(),
                done_bytes: None,
                total_bytes: None,
            }),
            12
        );

        let kind = |k: ErrorKind| bincode::serialize(&k).unwrap();
        assert_eq!(kind(ErrorKind::Internal), 5u32.to_le_bytes());
        assert_eq!(kind(ErrorKind::InputMismatch), 6u32.to_le_bytes());
        let mut buf = Vec::new();
        write_message(
            &mut buf,
            &WorkerResponse::Error {
                request_id: 4,
                kind: ErrorKind::InputMismatch,
                message: "sha256 mismatch".to_string(),
            },
        )
        .unwrap();
        assert_eq!(
            &buf[4..8],
            &8u32.to_le_bytes(),
            "Error is still the 9th response"
        );
        match read_message::<_, WorkerResponse>(&mut Cursor::new(buf)).unwrap() {
            WorkerResponse::Error {
                request_id, kind, ..
            } => {
                assert_eq!(request_id, 4);
                assert!(matches!(kind, ErrorKind::InputMismatch));
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    /// The sandboxed execute's request and response are single frames of their own.
    #[test]
    fn a_witness_execute_request_and_response_round_trip() {
        use crate::types::{
            WitnessExecutePo2, WitnessExecuteRequest, WitnessExecuteResponse, GUEST_EXIT_HALTED,
        };
        let req = WitnessExecuteRequest {
            elf: vec![0x7f, b'E', b'L', b'F'],
            prefix: vec![],
            w_len: 12,
            input_sha256: [1; 32],
            sys_rand_seed: [2; 32],
            po2s: vec![16, 20, 22],
            keccak_po2: 17,
            max_cycles: Some(1 << 30),
        };
        let mut buf = Vec::new();
        write_message(&mut buf, &req).unwrap();
        let got: WitnessExecuteRequest = read_message(&mut Cursor::new(buf)).unwrap();
        assert_eq!(got, req);

        let po2 = |p: u8| WitnessExecutePo2 {
            po2: p,
            cycles: 1 << p,
            journal: vec![p; 8],
            journal_len: 8,
            journal_sha256: [p; 32],
            exit_kind: GUEST_EXIT_HALTED,
            exit_code: 0,
            segment_bytes: 4096,
            peak_host_bytes: 1 << 28,
            sys_rand_draws: Some(u64::from(p) - 16),
        };
        // `None` (no draw seen) round-trips apart from `Some(0)` (only the runtime's).
        let unknown = WitnessExecutePo2 {
            sys_rand_draws: None,
            ..po2(22)
        };
        let resp = WitnessExecuteResponse {
            image_id: [3; 32],
            results: vec![po2(16), po2(20), unknown],
            sdk_version: "risc0-zkvm 3.2.0".to_string(),
            worker_version: "0.1.0".to_string(),
        };
        let mut buf = Vec::new();
        write_message(&mut buf, &resp).unwrap();
        let got: WitnessExecuteResponse = read_message(&mut Cursor::new(buf)).unwrap();
        assert_eq!(got, resp);

        // v16 appended `sys_rand_draws` to each po2: a v15 worker's response (the same fields
        // without it) does not decode, rather than read as a guest that drew nothing.
        #[derive(serde::Serialize)]
        struct V15Po2 {
            po2: u8,
            cycles: u64,
            journal: Vec<u8>,
            journal_len: u32,
            journal_sha256: [u8; 32],
            exit_kind: u8,
            exit_code: u32,
            segment_bytes: u64,
            peak_host_bytes: u64,
        }
        #[derive(serde::Serialize)]
        struct V15Response {
            image_id: [u8; 32],
            results: Vec<V15Po2>,
            sdk_version: String,
            worker_version: String,
        }
        let v15 = V15Response {
            image_id: [3; 32],
            results: vec![V15Po2 {
                po2: 20,
                cycles: 1 << 20,
                journal: vec![1; 8],
                journal_len: 8,
                journal_sha256: [4; 32],
                exit_kind: GUEST_EXIT_HALTED,
                exit_code: 0,
                segment_bytes: 4096,
                peak_host_bytes: 1 << 28,
            }],
            sdk_version: "risc0-zkvm 3.1.0".to_string(),
            worker_version: "0.1.0".to_string(),
        };
        let mut buf = Vec::new();
        write_message(&mut buf, &v15).unwrap();
        assert!(
            read_message::<_, WitnessExecuteResponse>(&mut Cursor::new(buf)).is_err(),
            "a v15 response must not decode as v16"
        );
        const _: () = assert!(PROTOCOL_VERSION >= 16);
    }

    /// The SP1 execute's request and response are frames of their own: each round-trips, with and
    /// without its options, and neither decodes as the risc0 frame of the same role (a worker of the
    /// other zkVM handed one fails to read it rather than run something else).
    #[test]
    fn an_sp1_witness_execute_request_and_response_round_trip() {
        use crate::types::{
            Sp1WitnessExecuteRequest, Sp1WitnessExecuteResponse, WitnessExecuteRequest,
            WitnessExecuteResponse,
        };
        let req = Sp1WitnessExecuteRequest {
            elf: vec![0x7f, b'E', b'L', b'F'],
            prefix: vec![9; 64],
            w_len: 12,
            input_sha256: [1; 32],
            proof_nonce: None,
            max_cycles: Some(1 << 30),
            memory_limit: 18 << 30,
        };
        let nonce = Sp1WitnessExecuteRequest {
            prefix: vec![],
            proof_nonce: Some([1, 2, 3, u32::MAX]),
            max_cycles: None,
            ..req.clone()
        };
        for r in [&req, &nonce] {
            let mut buf = Vec::new();
            write_message(&mut buf, r).unwrap();
            let got: Sp1WitnessExecuteRequest = read_message(&mut Cursor::new(&buf)).unwrap();
            assert_eq!(&got, r);
            assert!(
                read_message::<_, WitnessExecuteRequest>(&mut Cursor::new(&buf)).is_err(),
                "an SP1 request must not decode as a risc0 one"
            );
        }

        let resp = Sp1WitnessExecuteResponse {
            public_values: vec![5; 8],
            public_values_len: 8,
            public_values_sha256: [4; 32],
            exit_code: 0,
            cycles: 123_456,
            peak_host_bytes: 1 << 30,
            sdk_version: "sp1-sdk v6.0.0".to_string(),
            worker_version: "0.1.0".to_string(),
        };
        let halted = Sp1WitnessExecuteResponse {
            public_values: vec![],
            public_values_len: 0,
            exit_code: u64::MAX,
            ..resp.clone()
        };
        for r in [&resp, &halted] {
            let mut buf = Vec::new();
            write_message(&mut buf, r).unwrap();
            let got: Sp1WitnessExecuteResponse = read_message(&mut Cursor::new(&buf)).unwrap();
            assert_eq!(&got, r);
            assert!(
                read_message::<_, WitnessExecuteResponse>(&mut Cursor::new(&buf)).is_err(),
                "an SP1 response must not decode as a risc0 one"
            );
        }
    }

    /// v17 gave `Benchmark` the segment size a risc0 card's suite is proved at: every value
    /// round-trips, `None` included (the default size), and the programs keep their place.
    #[test]
    fn a_benchmark_carries_its_segment_size() {
        for po2 in [None, Some(18), Some(19), Some(20)] {
            let mut buf = Vec::new();
            write_message(
                &mut buf,
                &WorkerCommand::Benchmark {
                    programs: crate::benchmark_suite(crate::BACKEND_RISC0),
                    po2,
                },
            )
            .unwrap();
            match read_message::<_, WorkerCommand>(&mut Cursor::new(buf)).unwrap() {
                WorkerCommand::Benchmark { programs, po2: got } => {
                    assert_eq!(got, po2);
                    assert_eq!(programs, crate::benchmark_suite(crate::BACKEND_RISC0));
                }
                other => panic!("wrong variant: {other:?}"),
            }
        }
        // v17: an SP1 worker before it ignored the card's shard-size cap.
        const _: () = assert!(PROTOCOL_VERSION >= 17);
    }

    #[test]
    fn round_trip_response() {
        let resp = WorkerResponse::HelloAck {
            protocol_version: PROTOCOL_VERSION,
            backend: "risc0".to_string(),
            sdk_version: "risc0-zkvm 3.0.5".to_string(),
            worker_version: "0.1.0".to_string(),
        };
        let mut buf = Vec::new();
        write_message(&mut buf, &resp).unwrap();

        let mut cursor = Cursor::new(buf);
        let decoded: WorkerResponse = read_message(&mut cursor).unwrap();
        match decoded {
            WorkerResponse::HelloAck { backend, .. } => {
                assert_eq!(backend, "risc0");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn eof_returns_error() {
        let mut cursor = Cursor::new(Vec::<u8>::new());
        let result: Result<WorkerCommand, _> = read_message(&mut cursor);
        assert!(matches!(result, Err(FrameError::UnexpectedEof)));
    }

    #[test]
    fn frame_too_large_rejects_oversized_header() {
        // Verify that read_message rejects frames with a length header exceeding
        // MAX_FRAME_SIZE. We craft a header without allocating the full payload.
        let header = (MAX_FRAME_SIZE + 1).to_be_bytes();
        let mut data = Vec::new();
        data.extend_from_slice(&header);
        data.extend_from_slice(&[0u8; 100]); // small payload, doesn't matter
        let mut cursor = Cursor::new(data);
        let result: Result<WorkerCommand, _> = read_message(&mut cursor);
        assert!(matches!(result, Err(FrameError::FrameTooLarge { .. })));
    }

    #[test]
    fn multiple_messages() {
        let mut buf = Vec::new();
        let cmd1 = WorkerCommand::Capabilities;
        let cmd2 = WorkerCommand::Shutdown;
        write_message(&mut buf, &cmd1).unwrap();
        write_message(&mut buf, &cmd2).unwrap();

        let mut cursor = Cursor::new(buf);
        let d1: WorkerCommand = read_message(&mut cursor).unwrap();
        let d2: WorkerCommand = read_message(&mut cursor).unwrap();
        assert!(matches!(d1, WorkerCommand::Capabilities));
        assert!(matches!(d2, WorkerCommand::Shutdown));
    }
}
