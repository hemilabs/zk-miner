//! The tx-inclusion example builder (`sdk/examples/tx-inclusion`), built for wasm32 with the SDK's
//! pinned profile and run in the runner against a fake broker that answers `eth_getBlockByHash` with
//! a real Hemi testnet block (`reference/tx-inclusion/statement/tests/fixtures`); the statement then
//! checks the W it wrote, as the guest would.

mod common;

use std::path::Path;
use std::sync::OnceLock;

use common::*;
use hemiprove_tx_inclusion::{decode_journal, run as run_statement, Statement};
use zkminer_witness::context::{build_context, encode_context, DescriptorFields};
use zkminer_witness::envelope::{
    encode_evm_rpc_config, BuilderContextV1, Capability, Limits, CLASS_EVM_RPC_V1,
    METHOD_SET_STATE_READ,
};
use zkminer_witness::ipc::{exit, FetchStatus};
use zkminer_witness::WitnessJobV1;
use zkminer_witness_builder::prepass;

fn wasm() -> &'static [u8] {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| {
        let out = build_sdk(
            &["tx-inclusion-builder"],
            &Path::new(env!("CARGO_TARGET_TMPDIR")).join("sdk-target-txi"),
        );
        std::fs::read(out.join("tx_inclusion_builder.wasm")).unwrap()
    })
}

fn fixture(n: u64) -> serde_json::Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../reference/tx-inclusion/statement/tests/fixtures/hemi-testnet-{n}.json"
    ));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s.trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap()
}

fn context(params: Vec<u8>) -> Vec<u8> {
    let job = WitnessJobV1 {
        builderType: 1,
        builderId: [0x11; 32].into(),
        builderURIs: vec![],
        builderParams: params.into(),
        sources: vec![Capability {
            class: CLASS_EVM_RPC_V1,
            config: encode_evm_rpc_config(743_111, true, METHOD_SET_STATE_READ, 300).into(),
        }],
        limits: Limits {
            maxFetches: 4,
            maxFetchBytes: 1 << 24,
            maxRequestBytes: 65_536,
            maxResponseBytes: 1 << 22,
            maxBuilderFuel: 1 << 34,
            maxBuilderMemoryBytes: 1 << 28,
            maxBuilderSeconds: 60,
            maxWitnessBytes: 1 << 20,
            maxGuestCycles: 1 << 28,
        },
    };
    let d = DescriptorFields {
        program_id: [1; 32].into(),
        proof_system_id: [2; 32].into(),
        expected_journal_hash: [3; 32].into(),
        journal_fields: [4; 32].into(),
    };
    let ctx: BuilderContextV1 = build_context(743_111, [5; 20].into(), &d, &job);
    encode_context(&ctx)
}

fn block_reply(block: &serde_json::Value) -> Reply {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": block});
    Reply::Result(FetchStatus::Ok, serde_json::to_vec(&body).unwrap())
}

fn statement(f: &serde_json::Value, picks: &[usize]) -> Statement {
    let hashes = f["tx_hashes"].as_array().unwrap();
    Statement {
        block_hash: h32(f["hash"].as_str().unwrap()),
        txs: picks
            .iter()
            .map(|&i| (i as u64, h32(hashes[i].as_str().unwrap())))
            .collect(),
    }
}

#[test]
fn the_example_passes_the_prepass() {
    prepass(wasm(), 16 << 20).unwrap();
}

#[test]
fn the_example_writes_a_witness_the_statement_proves() {
    let f = fixture(7_333_038);
    let st = statement(&f, &[1, 2]);
    let o = run_full(
        wasm(),
        &context(st.builder_params(743_111)),
        cfg(),
        vec![block_reply(&f["block"])],
    );
    assert_eq!(o.code(), exit::OK, "{}", String::from_utf8_lossy(&o.log));
    assert!(o.started());
    // One request: the block with its transactions, by hash.
    assert_eq!(o.requests.len(), 1);
    let req = String::from_utf8_lossy(&o.requests[0].1);
    assert!(
        req.contains("eth_getBlockByHash")
            && req.contains(f["hash"].as_str().unwrap())
            && req.contains("true"),
        "{req}"
    );
    // The statement accepts the W, and its journal is the requester's header.
    let mut input = vec![0u8; 64];
    input.extend_from_slice(&o.w);
    let journal = run_statement(&input).unwrap();
    assert_eq!(decode_journal(&journal).unwrap().statement, st);
    assert_eq!(&journal[64..], &st.header()[..]);
}

#[test]
fn a_block_without_the_pinned_transaction_fails_the_builder() {
    let f = fixture(7_333_038);
    let mut st = statement(&f, &[1]);
    st.txs[0].1[0] ^= 1;
    let o = run_full(
        wasm(),
        &context(st.builder_params(743_111)),
        cfg(),
        vec![block_reply(&f["block"])],
    );
    assert_ne!(o.code(), exit::OK);
    assert!(o.w.is_empty());
    let log = String::from_utf8_lossy(&o.log);
    assert!(log.contains("another hash"), "{log}");
}
