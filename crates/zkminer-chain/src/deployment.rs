//! The deployed HemiProve stack zkminer talks to, and its startup verification (handoff §2, §13
//! test 1-2).
//!
//! Before the first transaction zkminer proves it is talking to the AUDITED code: every proxy is the
//! audited ERC-1967 proxy, every implementation and router facet it routes through is audited code,
//! and each proof system it serves wraps the audited native verifier whose `SELECTOR()` /
//! `VERIFIER_HASH()` is the seal prefix zkminer emits. The pins below are copied verbatim from the
//! deployed contracts repo (hemiprove-contracts 3bc441d, the deployed 8e1808b apart from its LICENSE:
//! `script/lib/ReleaseCorePins.sol` and `script/lib/VerifierPins.sol`) and are hashed the way that
//! repo hashes the chain (`script/lib/CoreRuntimePins.sol`, `VerifierPins._adapterProblem`), so they
//! are DEPLOYMENT-INDEPENDENT: an implementation's pin is its runtime keccak with its immutables
//! zeroed, and the same audited code verifies at any address. Only the addresses and the scan floor
//! are per-network.
//!
//! The same values were derived independently for the macOS beta (B9-CHAIN, 2026-11-17;
//! `docs/metal-port-notes/B9-CHAIN.md`) from the live 743111 code at block 7234324, and then checked
//! against the pin files at 8e1808b: `the_pins_match_the_contracts_repo` (run with
//! `ZKMINER_CONTRACTS_REPO=<checkout>`) requires every pin here to appear in them. On top of the pins,
//! risc0 3.0 and 3.1 seals (0x73c457ba, 0xe71e6620) are refused by selector ([`risc0_verifier_pin`]), a
//! config naming an abandoned 743111 stack is refused ([`abandoned_stack_refusal`]), and before the first
//! RISC Zero claim `Registry.verifyProof` must accept a known-good risc0 3.2 receipt
//! ([`risc0_preflight`]). The risc0 3.2 verifiers were deployed on 743111 on 2026-12-16
//! ([`pins::RISC0_V3_2_GROTH16_VERIFIER`], [`Risc0StarkPins::Pinned`]), and the Registry owner
//! switched `risczero.groth16.v1` and the `.r2` Keccak STARK ids to them on 2026-12-17 (blocks
//! 7,448,727 to 7,448,733). A fork of 743111 from before those switches still routes the ids to the
//! risc0 3.1 adapters, which fail these pins, so they are refused there.

use alloy::primitives::{address, b256, keccak256, Address, B256};
use alloy::providers::Provider;
use anyhow::{bail, Context, Result};

use crate::auction::ProofSystem;
use crate::client::ChainClient;
use zkminer_contracts::bindings::{
    IHemiProveAux, IHemiProveRegistry, IHemiProveStaking, IRiscZeroSelectable, ISP1NativeVerifier,
    IVerifierAdapter,
};

/// Release runtime pins: hemiprove-contracts 3bc441d `script/lib/ReleaseCorePins.sol`
/// (`RELEASE_CORE_RUNTIME_KECCAK`) for the core, and `script/lib/VerifierPins.sol` for the adapters
/// and native verifiers.
///
/// The core pins are `runtime-keccak` of the deploy-profile runtime with every immutable zeroed. The
/// only immutable of the pinned implementations is UUPS `__self` (their own address), which the repo
/// zeroes on chain as every 32-byte window equal to the left-padded address
/// (`CoreRuntimePins.maskedKeccak`): [`masked_keccak`] does exactly that. The facets and the proxy have
/// no immutable and are hashed as they are. The adapter pins zero their one immutable
/// (`nativeVerifier`) at fixed 32-byte offsets (`*_IMMUTABLES`), each of which must first hold the
/// verifier itself ([`immutables_are`]); the native verifiers' pins are raw runtime keccaks.
pub mod pins {
    use super::*;
    /// OpenZeppelin ERC1967Proxy (no immutable) — every core proxy.
    pub const ERC1967_PROXY: B256 =
        b256!("46a010df31eb642b47284650e80051e8f6239a0c995003d230b437810bc4b9b4");
    /// HemiProve router implementation (`ROUTER`; its one immutable, UUPS `__self`, zeroed).
    pub const ROUTER_IMPL: B256 =
        b256!("072ef9e8a858aea90b1643fb26d8636dfa49930d7c799750459531081a15b65b");
    /// HemiProveStaking implementation (`STAKING`; `__self` zeroed).
    pub const STAKING_IMPL: B256 =
        b256!("d4f7e362dd8e983aaa92839496f5323d25b226bda1c99576c58999c5ceae6046");
    /// HemiProveRegistry implementation (`REGISTRY`; `__self` zeroed).
    pub const REGISTRY_IMPL: B256 =
        b256!("66179b0a73aa40836725499dccca37576c75667d0f0ac6bf3b569354fc03b13f");
    /// ProgramRegistry implementation (`PROGRAM_REGISTRY`; `__self` zeroed).
    pub const PROGRAM_REGISTRY_IMPL: B256 =
        b256!("47e0b59907c774b24a7d9f8ff2b9a5dbb5d2dfe826e7e1062ce6a5379f715574");
    /// The five router facets (no immutable): `CORE`, `FULFILL`, `AUX`, `FULFILL_CYCLE`, `AUX_GOV`.
    pub const FACETS: [(&str, B256); 5] = [
        (
            "HemiProveCore",
            b256!("2f5c34ff5e6f9a5dca915a187969a81065437be9dad0350e881625dae18c5fbd"),
        ),
        (
            "HemiProveFulfill",
            b256!("50b6fe0ea4bb38f480809014f6d7d33b24e13b455c5fb42a191d45ddbd634e0b"),
        ),
        (
            "HemiProveAux",
            b256!("c9ea43491c3db833ba7cc6eae89e210f4a792f48810e4cb68933ce049599a682"),
        ),
        (
            "HemiProveFulfillCycle",
            b256!("6e11d32015642d76cf294fdf82dff9195d8b0c411a628d9609d31b68334342cd"),
        ),
        (
            "HemiProveAuxGov",
            b256!("3a7aeee0d0547b79d4dc8295531120caa0335bf4d0d110bf329bcddb6e28242f"),
        ),
    ];
    /// RiscZeroGroth16VerifierAdapter runtime (1,939 B) with its `nativeVerifier` immutable zeroed at
    /// [`RISC0_GROTH16_ADAPTER_IMMUTABLES`] (`RISC_ZERO_GROTH16_VERIFIER_ADAPTER_RUNTIME`).
    pub const RISC0_GROTH16_ADAPTER: B256 =
        b256!("dc362a202817f67a52ef910bf022660f3723a4b7fc5e451f9799be71fb7b0a89");
    pub const RISC0_GROTH16_ADAPTER_SIZE: usize = 1939;
    pub const RISC0_GROTH16_ADAPTER_IMMUTABLES: [usize; 3] = [101, 526, 1245];
    /// The risc0-ethereum v3.2.0 RiscZeroGroth16Verifier runtime (immutables filled, raw keccak), the
    /// verifier of risc0 3.2 receipts. risc0 3.2 fixes GHSA-2hwm-f3w3-mqh4: it changed the control
    /// root and the Groth16 verifier parameters (the 2026-12-01.1 setup), so no receipt this build
    /// proves verifies under the v3.1 verifier (26e455ef…, SELECTOR 0xe71e6620), and no risc0 3.1
    /// receipt verifies under this one.
    ///
    /// Deployed on 743111 on 2026-12-16 at `0xF8ea0FCdB28FEF180C0fD74aCaE7f7f7F8FB4CbE` (block
    /// 7,445,349; hemiprove-contracts `VerifierPins.RISC_ZERO_V3_2_GROTH16_RUNTIME`), under the
    /// adapter `0x0dC3EF90121A86DDeC2f0fFccBA8294A8b979B11`. `risczero.groth16.v1` routes to them
    /// since the Registry owner's switch of 2026-12-17 (block 7,448,727); before it, it routed to the
    /// v3.1 verifier, which fails this pin. `None` would refuse this build's selector everywhere (the
    /// test `no_risc0_3_2_pin_is_a_placeholder` keeps it filled).
    pub const RISC0_V3_2_GROTH16_VERIFIER: Option<B256> = Some(b256!(
        "6521d8cf0c614e2e79cc2b7c9383a9dff8c88aa5be32c06d037f35acf969e5b4"
    ));
    /// Its `SELECTOR()`: the first 4 bytes of the risc0 3.2 Groth16ReceiptVerifierParameters digest
    /// (2f34b762b3b9…, the 2026-12-01.1 setup), the prefix of every risc0-zkvm 3.2 seal.
    pub const RISC0_V3_2_SELECTOR: [u8; 4] = [0x2f, 0x34, 0xb7, 0x62];
    /// The `SELECTOR()` of the risc0-ethereum v3.1 verifier: the prefix of every risc0 3.1 Groth16
    /// seal. Kept only to name it in refusals ([`super::risc0_v3_1_refused`]).
    pub const RISC0_V3_1_SELECTOR: [u8; 4] = [0xe7, 0x1e, 0x66, 0x20];
    /// The `SELECTOR()` of the risc0-ethereum v3.0 verifier: the prefix of every risc0 3.0 Groth16
    /// seal. Kept only to name it in refusals ([`super::risc0_v3_0_refused`]): no deployment zkminer
    /// knows accepts it any more.
    pub const RISC0_V3_0_SELECTOR: [u8; 4] = [0x73, 0xc4, 0x57, 0xba];
    /// SP1Groth16VerifierAdapter runtime with its `nativeVerifier` immutable zeroed at
    /// [`SP1_GROTH16_ADAPTER_IMMUTABLES`] (1,851 B; `SP1_GROTH16_VERIFIER_ADAPTER_RUNTIME`).
    pub const SP1_GROTH16_ADAPTER: B256 =
        b256!("99d18017af86518b2b86cd982aeadc69ed9c5c9611a52ccae7b637eb1b0c636d");
    pub const SP1_GROTH16_ADAPTER_SIZE: usize = 1851;
    pub const SP1_GROTH16_ADAPTER_IMMUTABLES: [usize; 3] = [101, 527, 1165];
    /// SP1 circuit v6.1.0 Groth16 verifier (sp1-contracts v6.1.1 `SP1VerifierGroth16.sol`), runtime
    /// keccak (5,463 B, no immutables; `SP1_V6_1_0_GROTH16_RUNTIME`).
    pub const SP1_V6_1_0_GROTH16_VERIFIER: B256 =
        b256!("6e1a354cfd1694f27c6258729ce14a5b29fe57624d1d10c759a33aa2d7aa002b");
    /// Its `VERIFIER_HASH()`: sha256 of the circuit's `groth16_vk.bin` (SP1 SDK 6.1.0 to 6.10.0). The
    /// first 4 bytes prefix every v6.1.0 Groth16 seal.
    pub const SP1_V6_1_0_GROTH16_VERIFIER_HASH: B256 =
        b256!("4388a21c687fdd5f218d7e3d13190cac4c5355818d3605fd5fb811df468ee696");
    /// SP1PlonkVerifierAdapter runtime with its `nativeVerifier` immutable zeroed at
    /// [`SP1_PLONK_ADAPTER_IMMUTABLES`] (1,849 B; `SP1_PLONK_VERIFIER_ADAPTER_RUNTIME`). The two SP1
    /// adapters share their code and differ only in `name()`, so each pin admits only its own.
    pub const SP1_PLONK_ADAPTER: B256 =
        b256!("a8306b163225c75ecbf056f4b1de173fd7a1130ee61c5ba23c72b5f7f05c2ce0");
    pub const SP1_PLONK_ADAPTER_SIZE: usize = 1849;
    pub const SP1_PLONK_ADAPTER_IMMUTABLES: [usize; 3] = [101, 527, 1165];
    /// SP1 circuit v6.1.0 PLONK verifier (sp1-contracts v6.1.1 `SP1VerifierPlonk.sol`), runtime keccak
    /// (8,625 B, no immutables; `SP1_V6_1_0_PLONK_RUNTIME`).
    pub const SP1_V6_1_0_PLONK_VERIFIER: B256 =
        b256!("d41d21f0ede6aad839e0aaac997eea8e168333bc5d15fb5f520e385dcb227f47");
    /// Its `VERIFIER_HASH()`: sha256 of the circuit's `plonk_vk.bin`. The first 4 bytes prefix every
    /// v6.1.0 PLONK seal (964 B).
    pub const SP1_V6_1_0_PLONK_VERIFIER_HASH: B256 =
        b256!("5a093a2fcb46394f5cadfe55c44d4d572fad9cec7aeb38026b0278322ef07fac");
    /// The single-leg Keccak STARK id's `proofBytes` (`RiscZeroKeccakStarkAdapter.SELECTOR`): plan
    /// risc0-full §4.3's `bytes4(sha256(abi.encode("hemiprove.risc0.keccak-stark.v1", CONTROL_ID,
    /// INNER_CONTROL_ROOT, 17, 16, 17, 32, 8, 8, 16, 16, 8)))`, recomputed in this module's tests.
    /// risc0 3.2's constants give 0x0bd8ee7e (3.1's gave 0x48ed064e).
    pub const RISC0_KECCAK_STARK_SELECTOR: [u8; 4] = [0x0b, 0xd8, 0xee, 0x7e];
    /// The Keccak identity program's control ID (`KECCAK_IDENTITY_CONTROL_ID`, Facts' `CONTROL_ID`)
    /// in risc0 3.2 (3.1's was d65f139e…). zkminer-cli's tests check it against the linked
    /// `risc0-evm-model`.
    pub const RISC0_KECCAK_IDENTITY_CONTROL_ID: B256 =
        b256!("493156dd21001e549e3d3a1e9d599109af66ad976569ef03f6ecc898e2e8dde1");
    /// risc0 3.2's `ALLOWED_CONTROL_ROOT`, the inner root Facts inserts into every statement (3.1's
    /// was e6feef13…). zkminer-cli's tests check it against the linked risc0.
    pub const RISC0_V3_2_CONTROL_ROOT: B256 =
        b256!("361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775");
}

/// Why an older risc0's seal prefix is refused: this build proves risc0 3.2 receipts, which only a
/// risc0-ethereum v3.2 verifier accepts.
fn old_risc0_refused(version: &str, old: [u8; 4]) -> String {
    format!(
        "risc0 {version} Groth16 seals (SELECTOR 0x{old}) are refused: this zkminer proves \
         risc0-zkvm 3.2 receipts (GHSA-2hwm-f3w3-mqh4), which only a risc0-ethereum v3.2 verifier \
         (SELECTOR 0x{new}) accepts, and every fulfil with a {version} seal would revert \
         VerifierCallFailed. Remove prover.risc0_groth16_selector from the config so the build's own \
         3.2 selector is used",
        old = alloy::hex::encode(old),
        new = alloy::hex::encode(pins::RISC0_V3_2_SELECTOR),
    )
}

/// Why a risc0 3.0 seal prefix is refused (see [`old_risc0_refused`]).
pub fn risc0_v3_0_refused() -> String {
    old_risc0_refused("3.0", pins::RISC0_V3_0_SELECTOR)
}

/// Why a risc0 3.1 seal prefix is refused (see [`old_risc0_refused`]).
pub fn risc0_v3_1_refused() -> String {
    old_risc0_refused("3.1", pins::RISC0_V3_1_SELECTOR)
}

/// Why this build's own risc0 3.2 seals have no verifier pin yet: the placeholder
/// [`pins::RISC0_V3_2_GROTH16_VERIFIER`].
pub fn risc0_v3_2_pin_pending() -> String {
    format!(
        "no risc0-ethereum v3.2 Groth16 verifier (SELECTOR 0x{}) is pinned in this zkminer yet: \
         risc0 3.2 receipts (GHSA-2hwm-f3w3-mqh4) verify only under a v3.2 verifier, and until a \
         zkminer release pins its deployment every risc0 Groth16 claim is refused",
        alloy::hex::encode(pins::RISC0_V3_2_SELECTOR),
    )
}

/// The native-verifier pin (raw runtime keccak) for risc0 Groth16 seals prefixed with
/// `seal_prefix`, or why there is none: 3.2's is [`pins::RISC0_V3_2_GROTH16_VERIFIER`] (refused
/// while that is a placeholder, [`risc0_v3_2_pin_pending`]); 3.1's and 3.0's are refused
/// ([`risc0_v3_1_refused`], [`risc0_v3_0_refused`]), and so is any other selector.
pub fn risc0_verifier_pin(seal_prefix: [u8; 4]) -> std::result::Result<B256, String> {
    if seal_prefix == pins::RISC0_V3_2_SELECTOR {
        return pins::RISC0_V3_2_GROTH16_VERIFIER.ok_or_else(risc0_v3_2_pin_pending);
    }
    if seal_prefix == pins::RISC0_V3_1_SELECTOR {
        return Err(risc0_v3_1_refused());
    }
    if seal_prefix == pins::RISC0_V3_0_SELECTOR {
        return Err(risc0_v3_0_refused());
    }
    Err(format!(
        "no risc0 Groth16 verifier is pinned for seal SELECTOR 0x{} (this build's: 3.2 0x{})",
        alloy::hex::encode(seal_prefix),
        alloy::hex::encode(pins::RISC0_V3_2_SELECTOR),
    ))
}

/// The startup notice for a build whose risc0 seals cannot be checked against a pinned verifier
/// (see [`risc0_verifier_pin`]), or `None` when one is pinned or the operator skipped the code pins.
/// Pure, so the caller logs it before any RPC: an operator learns what is missing even when the
/// chain cannot be reached.
pub fn risc0_verifier_pin_notice(seal_prefix: [u8; 4], pins_skipped: bool) -> Option<String> {
    if pins_skipped {
        return None;
    }
    risc0_verifier_pin(seal_prefix).err()
}

/// A known-good risc0 3.2 Groth16 receipt of zkminer's fibonacci benchmark guest (input 1000, proven
/// on the CPU by the pinned risc0 fork, the Groth16 step in the `risc0-groth16-prover:v2026-12-01.1`
/// image), as zkminer sends it: image id, journal and the 260-byte on-chain seal (`SELECTOR`
/// 0x2f34b762 then the proof). [`ChainClient::verify_proof_system`] `eth_call`s
/// `Registry.verifyProof` with it (handoff §5: "check `Registry.verifyProof` ... on one of your own
/// receipts before the first RISC Zero claim"): a risc0 3.2 seal the chain's adapter rejects would
/// make every fulfil revert after the collateral-locking claim. It is a benchmark receipt bound to no
/// job, so showing it to the RPC operator publishes nothing of value.
pub mod risc0_preflight {
    use super::*;
    pub const IMAGE_ID: B256 =
        b256!("98d36d3e69c3229eae5aafafb1926faef69e3e35c47ebf3f03900c3f332c430a");
    pub const JOURNAL: [u8; 8] = [0x4b, 0x60, 0xc0, 0x5c, 0xc7, 0x4d, 0x59, 0x0b];
    pub const SEAL_HEX: &str = concat!(
    "2f34b7620c1c6245f487485aa4b946bb98040adb98d323c2a324c74f522199b10402ac4f1faccd4207df4f7e3be95c4df028",
    "5bed1cfddd781128e66659a3080b71c90f7724911508cf6845b54b6f9fa2bfa28fd2641686b88429e096b827111ec641f843",
    "28fe0dfc5b94893f5b22c26600543078695e8e8fd239f12c2ad71532743bd2f82874d5e3ba4eb40be69e0267b18927de55fe",
    "0c1e5a00499ab80f661d751a821c1e49f746da259a02245b0f2439f90cbe96846218367b3290306f5bfed951d92e0071aa5f",
    "d62c90b30fa86748ae424fbe59880b579c3c0dffbf2e0edec14292241e9f45a4046a91d70be19d3b05ddf3b3b7302e0c25dd",
    "86f4f71699ca020df0b5",
    );
    /// Revert knob: `ZKMINER_SKIP_RISC0_RECEIPT_PREFLIGHT=1` skips the `eth_call`.
    pub const SKIP_ENV: &str = "ZKMINER_SKIP_RISC0_RECEIPT_PREFLIGHT";

    pub fn seal() -> Vec<u8> {
        alloy::hex::decode(SEAL_HEX).expect("hex seal")
    }

    pub fn skipped() -> bool {
        zkminer_config::env::flag(SKIP_ENV, false)
    }

    alloy::sol! {
        #[sol(rpc)]
        interface IRegistryVerify {
            function verifyProof(bytes32 proofSystemId, bytes32 programId, bytes publicValues, bytes proofBytes, bytes extraVerifierData) external view returns (uint64);
        }
    }
}

/// ERC-1967 implementation slot: `bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1)`.
const ERC1967_IMPL_SLOT: B256 =
    b256!("360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");

/// The Keccak STARK pins `verify_keccak_stark` checks on `chain_id`: `(Facts (address, runtime
/// keccak), adapters' runtime keccaks)` for a known deployment that pins them, `None` for an unknown
/// deployment (whose adapter is taken at its word), and a refusal for a known deployment whose pins
/// are a placeholder ([`Risc0StarkPins::Pending`]). Pure: the refusal comes before any RPC.
#[allow(clippy::type_complexity)]
pub fn keccak_stark_pins(
    chain_id: u64,
    ps: ProofSystem,
) -> std::result::Result<Option<((Address, B256), (B256, B256))>, ProofSystemRefused> {
    match known_deployment(chain_id).map(|d| d.risc0_stark) {
        Some(Risc0StarkPins::Pending(why)) => {
            Err(ProofSystemRefused(format!("{}: {why}", ps.label())))
        }
        Some(Risc0StarkPins::Pinned { facts, adapters }) => Ok(Some((facts, adapters))),
        None => Ok(None),
    }
}

/// What a verified Keccak STARK id routes to (`ChainClient::verify_keccak_stark`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeccakStarkRoute {
    pub adapter: Address,
    /// The Facts registry the adapter reads, where sessions go.
    pub facts: Address,
    /// The single-leg id's `proofBytes` (the adapter's 4-byte `SELECTOR`); `None` for the hybrid,
    /// whose `proofBytes` is the 260-byte Groth16 seal.
    pub selector: Option<[u8; 4]>,
}

/// A known deployment: the addresses an operator's config must name on that chain.
#[derive(Debug, Clone, Copy)]
pub struct KnownDeployment {
    pub name: &'static str,
    pub chain_id: u64,
    pub router: Address,
    pub staking: Address,
    pub registry: Address,
    pub token: Address,
    pub program_registry: Address,
    /// The deployment record's `fromBlock`: no HemiProve log exists below it, so every log scan
    /// (job discovery, lock recovery, descriptor reconstruction) is floored here.
    pub scan_from_block: u64,
    /// Raw runtime keccak of the stake token (no repo pin exists for the testnet token).
    pub token_codehash: B256,
    /// This deployment's RISC Zero Keccak STARK verifier for this build's risc0.
    pub risc0_stark: Risc0StarkPins,
}

/// A known deployment's RISC Zero Keccak STARK verifier pins (`ChainClient::verify_keccak_stark`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Risc0StarkPins {
    /// PLACEHOLDER: the deployment has no Keccak STARK verifier for this build's risc0 yet (why).
    /// Both Keccak STARK ids are refused before any RPC, whatever `ZKMINER_SKIP_CODE_PINS` says, and
    /// the test `no_risc0_3_2_pin_is_a_placeholder` fails.
    Pending(&'static str),
    /// The Facts registry the Keccak STARK adapters must read and its raw runtime keccak (immutables
    /// filled), and the raw runtime keccaks (immutables filled) of the adapters:
    /// `(risczero.keccak-stark.v1.r2, risczero.groth16+keccak-stark.v1.r2)`.
    Pinned {
        facts: (Address, B256),
        adapters: (B256, B256),
    },
}

/// 743111's addresses, shared with the config's fill of an empty `[contracts]`.
const TESTNET_CONTRACTS: zkminer_config::BuiltinContracts =
    zkminer_config::config::HEMI_TESTNET_743111_CONTRACTS;

/// Hemi testnet, deployed 2026-11-16 from hemiprove-contracts 3bc441d (8e1808b) with the risc0 3.1
/// verifier (handoff §1-§2); its RISC Zero ids have routed to the risc0 3.2 verifiers since
/// 2026-12-17 (see `risc0_stark` below and [`pins::RISC0_V3_2_GROTH16_VERIFIER`]). Every older
/// 743111 stack (the 2026-10-29 one had router `0xE1a492Dc…470e`) — and the old free-mint tHEMI
/// `0x60525eEB…E698` — is abandoned. The tHEMI token did not change.
pub const HEMI_TESTNET_743111: KnownDeployment = KnownDeployment {
    name: "Hemi testnet (743111, 2026-11-16)",
    chain_id: TESTNET_CONTRACTS.chain_id,
    // The addresses an empty `[contracts]` is filled from at load: one list for both.
    router: TESTNET_CONTRACTS.router,
    staking: TESTNET_CONTRACTS.staking,
    registry: TESTNET_CONTRACTS.registry,
    token: TESTNET_CONTRACTS.token,
    program_registry: TESTNET_CONTRACTS.program_registry,
    // The deployment record's `fromBlock`; the router was created in block 7226099.
    scan_from_block: 7_226_094,
    token_codehash: b256!("536084d8a9d1773c86d8dd25aef9e619741e48e072dbbfdc30cad81bc2521aba"),
    // The risc0 3.2 Keccak STARK verifier, deployed on 2026-12-16 in blocks 7,445,360 to 7,445,414
    // (hemiprove-contracts `scripts/risc0-stark-deploy.py`, canonical salt): Facts 0x2029…4286
    // (`pins::RISC0_KECCAK_IDENTITY_CONTROL_ID`, `pins::RISC0_V3_2_CONTROL_ROOT`), the single-leg
    // adapter 0x02f5…3C43 (SELECTOR `pins::RISC0_KECCAK_STARK_SELECTOR`) and the hybrid 0x0c8e…ae9C
    // over the v3.2 Groth16 verifier 0xF8ea…4CbE. The Registry owner switched the `.r2` ids to them
    // from the risc0 3.1 build (Facts 0xa1e6…7F7F, adapters 0x56C4…1902 and 0x5353…d6e9) on
    // 2026-12-17 (blocks 7,448,729 and 7,448,733); the 3.1 adapters fail these pins.
    risc0_stark: Risc0StarkPins::Pinned {
        facts: (
            address!("2029A26B28727079740F7B1C118d8b8C39794286"),
            b256!("266c37761f5c45869e272beb844450c16071a4f0b5c70414c83c38bca60200b4"),
        ),
        adapters: (
            b256!("f46f7dc5bb83b64fdb92b57748e371177bf4cde64d30d5fef03da5be9100ecf1"),
            b256!("96a74a06112e131ecbe5c2fb8e19b280d6aa8827d99958263d148151fe30f716"),
        ),
    },
};

/// Contracts of abandoned 743111 stacks: `(what, address)`. A config naming any of them is refused
/// with [`abandoned_stack_refusal`], even under `ZKMINER_ALLOW_UNKNOWN_DEPLOYMENT=1` (they are dead,
/// not merely unknown; the 2026-10-29 RISC Zero adapter verifies only risc0 3.0 seals).
pub const ABANDONED_743111: [(&str, Address); 6] = [
    (
        "the 2026-10-29 router",
        address!("E1a492Dc6D57fCC2B6deb5B64087E69666cA470e"),
    ),
    (
        "the 2026-10-29 Staking",
        address!("44b2DDCfBe37900917E3750A4996BA007F4aA66E"),
    ),
    (
        "the 2026-10-29 Registry",
        address!("77fDb1DCE2224B75BA295f2Cdd87Ba5247d4BBc6"),
    ),
    (
        "the 2026-10-29 ProgramRegistry",
        address!("CC761A929747A81e34517e1f4F98247da925cAb4"),
    ),
    (
        "the old free-mint tHEMI",
        address!("60525eEBB1BD630Fb093d433675E28221DE1E698"),
    ),
    // An older stack's router (the since-deleted example cast submitter's, before B9-CHAIN).
    (
        "an older router",
        address!("9ce16C8e61BFe6f1a86965f3B22C48562E82Cf76"),
    ),
];

/// Why a config naming an abandoned 743111 contract is refused, or `None`. `configured` is
/// `(config key, address)`.
pub fn abandoned_stack_refusal(chain_id: u64, configured: &[(&str, Address)]) -> Option<String> {
    if chain_id != HEMI_TESTNET_743111.chain_id {
        return None;
    }
    let hits: Vec<String> = configured
        .iter()
        .filter_map(|(key, got)| {
            ABANDONED_743111
                .iter()
                .find(|(_, a)| a == got)
                .map(|(what, _)| format!("{key} {got} is {what}"))
        })
        .collect();
    (!hits.is_empty()).then(|| {
        format!(
            "the config names an ABANDONED HemiProve stack on 743111 ({}). It was replaced on \
             2026-11-16 by {} (router {}, verifies risc0 3.2 seals only); nothing there will ever be \
             paid. Delete [contracts] from the config (it is filled from the built-in deployment)",
            hits.join("; "),
            HEMI_TESTNET_743111.name,
            HEMI_TESTNET_743111.router
        )
    })
}

/// How the configured `[router, staking, registry, token, program_registry]` differ from `k`'s,
/// one line each (none: they are `k`'s).
pub fn deployment_mismatches(k: &KnownDeployment, configured: [Address; 5]) -> Vec<String> {
    [
        ("hemi_prove (router)", k.router),
        ("hemi_prove_staking", k.staking),
        ("hemi_prove_registry", k.registry),
        ("hemi_token", k.token),
        // Program metadata (ELF URIs) comes only from here: a missing or stale address would pass
        // every other check and then refuse every program's ELF.
        ("program_registry", k.program_registry),
    ]
    .into_iter()
    .zip(configured)
    .filter(|((_, want), got)| got != want)
    .map(|((n, want), got)| format!("{n} is {got}, the live deployment's is {want}"))
    .collect()
}

/// Why a config whose `[contracts]` differ from the known deployment `k` is refused.
pub fn mismatch_refusal(k: &KnownDeployment, mismatches: &[String]) -> String {
    format!(
        "the configured contracts are not {} — {}. Older stacks on this chain are abandoned: delete \
         [contracts] from the config (it is filled from the built-in deployment), or set \
         ZKMINER_ALLOW_UNKNOWN_DEPLOYMENT=1 to target another deployment on purpose",
        k.name,
        mismatches.join("; ")
    )
}

/// The known deployment on `chain_id`, if any. (Hemi mainnet, 43111, has none yet.)
pub fn known_deployment(chain_id: u64) -> Option<&'static KnownDeployment> {
    [&HEMI_TESTNET_743111]
        .into_iter()
        .find(|d| d.chain_id == chain_id)
}

/// keccak256 of `code` with every 32-byte window equal to `value` left-padded zeroed, scanning
/// forward and skipping past each match: hemiprove-contracts `CoreRuntimePins.maskedKeccak`, the hash
/// `ReleaseCorePins` pins. A UUPS implementation's `__self` immutable is its own address, so
/// `masked_keccak(code, implementation)` is its pin hash (`runtimeKeccak`). A stray match can only
/// make the hash differ from the pin (fail closed).
pub fn masked_keccak(code: &[u8], value: Address) -> B256 {
    let word = B256::left_padding_from(value.as_slice());
    let mut buf = code.to_vec();
    let mut i = 0;
    while i + 32 <= buf.len() {
        if buf[i..i + 32] == word[..] {
            buf[i..i + 32].fill(0);
            i += 32;
        } else {
            i += 1;
        }
    }
    keccak256(&buf)
}

/// keccak256 of `code` with a 32-byte immutable slot zeroed at each offset (the repo's
/// `*_IMMUTABLES` byte offsets). `None` if an offset runs past the code.
pub fn keccak_offsets_zeroed(code: &[u8], offsets: &[usize]) -> Option<B256> {
    let mut buf = code.to_vec();
    for &off in offsets {
        buf.get_mut(off..off + 32)?.fill(0);
    }
    Some(keccak256(&buf))
}

/// Whether every 32-byte word of `code` at `offsets` is `word`: the immutables
/// [`keccak_offsets_zeroed`] blanks must hold the value the caller then pins, or the pinned value and
/// the one the code actually uses can differ.
pub fn immutables_are(code: &[u8], offsets: &[usize], word: B256) -> bool {
    offsets
        .iter()
        .all(|&off| code.get(off..off + 32) == Some(word.as_slice()))
}

/// Whether the operator opted out of the audited-code checks (e.g. a governance upgrade landed
/// before this zkminer shipped its pins). Never skips the chain-id, address or wiring checks.
pub fn code_pins_skipped() -> bool {
    zkminer_config::env::flag("ZKMINER_SKIP_CODE_PINS", false)
}

/// A proof system that was READ and is definitely not serveable right now (disabled, swapped to
/// unaudited code, a SELECTOR mismatch) — as opposed to an RPC failure, which says nothing. Only this
/// clears a previous "verified" verdict.
#[derive(Debug, Clone)]
pub struct ProofSystemRefused(pub String);

impl std::fmt::Display for ProofSystemRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ProofSystemRefused {}

/// The deployment was READ and is definitely not the audited, configured stack (other addresses,
/// other wiring, other code) — as opposed to an RPC failure, which says nothing. Only this clears a
/// previous "verified" verdict.
#[derive(Debug, Clone)]
pub struct DeploymentRefused(pub String);

impl std::fmt::Display for DeploymentRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for DeploymentRefused {}

macro_rules! refuse {
    ($($arg:tt)*) => {
        return Err(DeploymentRefused(format!($($arg)*)).into())
    };
}

impl ChainClient {
    /// Verify the configured stack before the first transaction (handoff §13 test 1): no address is
    /// an abandoned stack's; on a chain with a known deployment the addresses are that deployment's
    /// (unless `ZKMINER_ALLOW_UNKNOWN_DEPLOYMENT=1` targets another on purpose), while on a chain with
    /// none (Hemi mainnet today) they are trusted as configured; and on every chain the router's own
    /// wiring names the configured Staking/Registry/token, and every proxy, implementation and router
    /// facet zkminer calls through is the audited code. Returns a human summary on success.
    pub async fn verify_deployment(&self) -> Result<Vec<String>> {
        let mut report = Vec::new();
        // 0. An abandoned stack is refused outright (no opt-out: it is dead, not unknown).
        if let Some(why) = abandoned_stack_refusal(
            self.chain_id,
            &[
                ("hemi_prove (router)", self.hemi_prove),
                ("hemi_prove_staking", self.hemi_prove_staking),
                ("hemi_prove_registry", self.hemi_prove_registry),
                ("hemi_token", self.hemi_token),
                (
                    "program_registry",
                    self.program_registry.unwrap_or(Address::ZERO),
                ),
            ],
        ) {
            refuse!("{why}");
        }
        // 1. Known deployment: refuse a dead stack on a known chain.
        match known_deployment(self.chain_id) {
            Some(k) => {
                let mismatches = deployment_mismatches(
                    k,
                    [
                        self.hemi_prove,
                        self.hemi_prove_staking,
                        self.hemi_prove_registry,
                        self.hemi_token,
                        self.program_registry.unwrap_or(Address::ZERO),
                    ],
                );
                if !mismatches.is_empty() {
                    if zkminer_config::env::flag("ZKMINER_ALLOW_UNKNOWN_DEPLOYMENT", false) {
                        tracing::warn!(
                            "configured contracts differ from {} ({}) — continuing because \
                             ZKMINER_ALLOW_UNKNOWN_DEPLOYMENT=1",
                            k.name,
                            mismatches.join("; ")
                        );
                    } else {
                        refuse!("{}", mismatch_refusal(k, &mismatches));
                    }
                } else {
                    report.push(format!("addresses: {}", k.name));
                }
            }
            None => report.push(format!(
                "addresses: no known deployment on chain {} — trusting the config",
                self.chain_id
            )),
        }

        // 2. Wiring: the router's own getters must name the configured contracts.
        let aux = IHemiProveAux::new(self.hemi_prove, &*self.provider);
        let staking = aux.staking().call().await.context("router.staking()")?;
        let registry = aux.registry().call().await.context("router.registry()")?;
        let token = aux.hemiToken().call().await.context("router.hemiToken()")?;
        let staking_token = IHemiProveStaking::new(self.hemi_prove_staking, &*self.provider)
            .hemiToken()
            .call()
            .await
            .context("Staking.hemiToken()")?;
        for (what, got, want) in [
            ("router.staking()", staking, self.hemi_prove_staking),
            ("router.registry()", registry, self.hemi_prove_registry),
            ("router.hemiToken()", token, self.hemi_token),
            ("Staking.hemiToken()", staking_token, self.hemi_token),
        ] {
            if got != want {
                refuse!("{what} is {got} but the config names {want}");
            }
        }
        report.push("wiring: router.staking/registry/hemiToken and Staking.hemiToken match".into());

        // 3. Audited code.
        if code_pins_skipped() {
            tracing::warn!(
                "ZKMINER_SKIP_CODE_PINS=1: NOT verifying that the router, Staking, Registry, their \
                 facets, and the proof systems' adapters and verifiers run the audited code"
            );
            report.push("code: SKIPPED (ZKMINER_SKIP_CODE_PINS=1)".into());
            return Ok(report);
        }
        let mut proxies = vec![
            ("router", self.hemi_prove, pins::ROUTER_IMPL),
            ("Staking", self.hemi_prove_staking, pins::STAKING_IMPL),
            ("Registry", self.hemi_prove_registry, pins::REGISTRY_IMPL),
        ];
        if let Some(pr) = self.program_registry {
            proxies.push(("ProgramRegistry", pr, pins::PROGRAM_REGISTRY_IMPL));
        }
        for (name, proxy, impl_pin) in proxies {
            let code = self
                .provider
                .get_code_at(proxy)
                .await
                .with_context(|| format!("{name} code"))?;
            if keccak256(&code) != pins::ERC1967_PROXY {
                refuse!(
                    "{name} {proxy} is not the audited ERC1967Proxy (runtime keccak {})",
                    keccak256(&code)
                );
            }
            let slot = self
                .provider
                .get_storage_at(proxy, ERC1967_IMPL_SLOT.into())
                .await
                .with_context(|| format!("{name} implementation slot"))?;
            let implementation = Address::from_word(B256::from(slot));
            let icode = self
                .provider
                .get_code_at(implementation)
                .await
                .with_context(|| format!("{name} implementation code"))?;
            if masked_keccak(&icode, implementation) != impl_pin {
                refuse!(
                    "{name} implementation {implementation} is not the audited code (pin {impl_pin}) \
                     (set ZKMINER_SKIP_CODE_PINS=1 only after verifying an upgrade)"
                );
            }
        }
        // Every selector zkminer sends to the router must route to an audited facet (or be served by
        // the pinned router implementation itself: getFacet == 0).
        use alloy::sol_types::SolCall;
        use zkminer_contracts::bindings::{IHemiProveCore as C, IHemiProveFulfill as F};
        let selectors: [[u8; 4]; 17] = [
            C::claimJobCall::SELECTOR,
            F::fulfillJobCall::SELECTOR,
            // Witness jobs fulfil without resending `inputData` (`jobs::fulfill_job_hashed`).
            F::fulfillJobHashedCall::SELECTOR,
            F::releaseJobCall::SELECTOR,
            F::graceReleaseCall::SELECTOR,
            IHemiProveAux::getJobStatusViewCall::SELECTOR,
            IHemiProveAux::jobsCall::SELECTOR,
            IHemiProveAux::getJobExtrasCall::SELECTOR,
            IHemiProveAux::getJobSnapshotsCall::SELECTOR,
            IHemiProveAux::getPremiumCapCall::SELECTOR,
            IHemiProveAux::bidConfigsCall::SELECTOR,
            IHemiProveAux::MIN_COLLATERAL_AMOUNTCall::SELECTOR,
            IHemiProveAux::pausedCall::SELECTOR,
            IHemiProveAux::getUnionClockCall::SELECTOR,
            IHemiProveAux::getKeyClockCall::SELECTOR,
            IHemiProveAux::jobProofSystemsCall::SELECTOR,
            C::withdrawCall::SELECTOR,
        ];
        let facet_sig = alloy::primitives::keccak256("getFacet(bytes4)");
        // Several selectors route to one facet: read and hash each facet's code once.
        let mut audited_facets: std::collections::HashSet<Address> =
            std::collections::HashSet::new();
        for sel in selectors {
            let mut data = facet_sig[..4].to_vec();
            let mut word = [0u8; 32];
            word[..4].copy_from_slice(&sel);
            data.extend_from_slice(&word);
            let tx = alloy::rpc::types::TransactionRequest::default()
                .to(self.hemi_prove)
                .input(data.into());
            let out = self.provider.call(tx).await.context("router.getFacet")?;
            if out.len() < 32 {
                refuse!(
                    "router.getFacet(0x{}) returned {} bytes",
                    alloy::hex::encode(sel),
                    out.len()
                );
            }
            let facet = Address::from_slice(&out[12..32]);
            if facet == Address::ZERO || audited_facets.contains(&facet) {
                continue; // served by the pinned router implementation itself, or already checked
            }
            let fcode = self
                .provider
                .get_code_at(facet)
                .await
                .context("facet code")?;
            let h = keccak256(&fcode);
            if pins::FACETS.iter().any(|(_, p)| *p == h) {
                audited_facets.insert(facet);
            } else {
                refuse!(
                    "router selector 0x{} routes to {facet}, which is not an audited facet (keccak {h})",
                    alloy::hex::encode(sel)
                );
            }
        }
        if let Some(k) = known_deployment(self.chain_id) {
            if self.hemi_token == k.token {
                let tcode = self
                    .provider
                    .get_code_at(self.hemi_token)
                    .await
                    .context("token code")?;
                if keccak256(&tcode) != k.token_codehash {
                    refuse!(
                        "stake token {} has unexpected code (keccak {})",
                        self.hemi_token,
                        keccak256(&tcode)
                    );
                }
            }
        }
        report.push(
            "code: router/Staking/Registry proxies, implementations and routed facets are the audited code"
                .into(),
        );
        Ok(report)
    }

    /// The Registry's adapter for `ps` right now: `(adapter address, status)`. Cheap (one call); used
    /// to notice an adapter swap or disable between full [`Self::verify_proof_system`] runs.
    pub async fn adapter_entry(&self, ps: ProofSystem) -> Result<(Address, u8)> {
        let reg = IHemiProveRegistry::new(self.hemi_prove_registry, &*self.provider);
        let entry = reg
            .getAdapter(ps.id())
            .call()
            .await
            .with_context(|| format!("Registry.getAdapter({})", ps.label()))?;
        Ok((entry.adapter, entry.status))
    }

    /// Verify a proof system zkminer will serve (handoff §13 test 2): its adapter is registered and
    /// claimable (Active or Deprecated), it is the audited adapter code, and it wraps the audited native
    /// verifier whose seal prefix equals `seal_prefix` (the 4 bytes zkminer prepends). Returns the
    /// adapter it verified, so a later swap (`executePendingReactivation`) can be noticed.
    pub async fn verify_proof_system(
        &self,
        ps: ProofSystem,
        seal_prefix: [u8; 4],
    ) -> Result<Address> {
        let reg = IHemiProveRegistry::new(self.hemi_prove_registry, &*self.provider);
        let entry = reg
            .getAdapter(ps.id())
            .call()
            .await
            .with_context(|| format!("Registry.getAdapter({})", ps.label()))?;
        // AdapterStatus: 0 Unregistered, 1 Active, 2 Deprecated (still claimable), 3 Disabled.
        if !matches!(entry.status, 1 | 2) {
            return Err(ProofSystemRefused(format!(
                "{} adapter status is {} (not Active/Deprecated)",
                ps.label(),
                entry.status
            ))
            .into());
        }
        match ps {
            ProofSystem::Risc0Groth16 => {}
            ProofSystem::Sp1Groth16 | ProofSystem::Sp1Plonk => {
                return self.verify_sp1(ps, entry.adapter, seal_prefix).await;
            }
            ProofSystem::Risc0KeccakStark | ProofSystem::Risc0Hybrid => {
                return self
                    .verify_keccak_stark(ps, entry.adapter, seal_prefix)
                    .await
                    .map(|route| route.adapter);
            }
            ProofSystem::OpenVmHalo2 => {
                bail!(
                    "{}: no pinned verifier — zkminer does not serve it yet",
                    ps.label()
                )
            }
        }
        let native = IVerifierAdapter::new(entry.adapter, &*self.provider)
            .nativeVerifier()
            .call()
            .await
            .context("adapter.nativeVerifier()")?;
        if !code_pins_skipped() {
            let acode = self
                .provider
                .get_code_at(entry.adapter)
                .await
                .context("adapter code")?;
            // Its immutables are its verifier: each must be the `nativeVerifier()` pinned below, or
            // `verifyProof` could call another one (VerifierPins._adapterProblem checks the same).
            if !adapter_matches(
                &acode,
                pins::RISC0_GROTH16_ADAPTER_SIZE,
                &pins::RISC0_GROTH16_ADAPTER_IMMUTABLES,
                pins::RISC0_GROTH16_ADAPTER,
                native,
            ) {
                return Err(ProofSystemRefused(format!(
                    "{} adapter {} is not the audited RiscZeroGroth16VerifierAdapter",
                    ps.label(),
                    entry.adapter
                ))
                .into());
            }
            // The pin follows the seal's selector: 3.2's verifier for 0x2f34b762 (refused while it
            // is a placeholder); a 3.1 or 3.0 seal prefix (0xe71e6620, 0x73c457ba) or any other is
            // refused with the reason.
            let pin = risc0_verifier_pin(seal_prefix)
                .map_err(|why| ProofSystemRefused(format!("{}: {why}", ps.label())))?;
            let vcode = self
                .provider
                .get_code_at(native)
                .await
                .context("verifier code")?;
            if keccak256(&vcode) != pin {
                return Err(ProofSystemRefused(format!(
                    "{} native verifier {native} is not the audited risc0-ethereum v3.2 verifier \
                     (the pin for seal SELECTOR 0x{})",
                    ps.label(),
                    alloy::hex::encode(seal_prefix)
                ))
                .into());
            }
        }
        let selector = IRiscZeroSelectable::new(native, &*self.provider)
            .SELECTOR()
            .call()
            .await
            .context("verifier SELECTOR()")?;
        if selector.0 != seal_prefix {
            return Err(ProofSystemRefused(format!(
                "{} verifier SELECTOR() is 0x{} but zkminer's seals are prefixed 0x{} — every proof \
                 would revert VerifierCallFailed",
                ps.label(),
                alloy::hex::encode(selector),
                alloy::hex::encode(seal_prefix)
            ))
            .into());
        }
        if seal_prefix == pins::RISC0_V3_2_SELECTOR && !risc0_preflight::skipped() {
            self.risc0_receipt_preflight(ps).await?;
        }
        Ok(entry.adapter)
    }

    /// `eth_call` `Registry.verifyProof(risczero.groth16.v1, ...)` with
    /// [`risc0_preflight`]'s known-good risc0 3.2 receipt. A revert (the chain's verifier
    /// rejects what this build makes) refuses the proof system; an RPC failure says nothing.
    async fn risc0_receipt_preflight(&self, ps: ProofSystem) -> Result<()> {
        use risc0_preflight::IRegistryVerify;
        let reg = IRegistryVerify::new(self.hemi_prove_registry, &*self.provider);
        let call = reg.verifyProof(
            ps.id(),
            risc0_preflight::IMAGE_ID,
            risc0_preflight::JOURNAL.to_vec().into(),
            risc0_preflight::seal().into(),
            alloy::primitives::Bytes::new(),
        );
        match call.call().await {
            Ok(_) => Ok(()),
            Err(e) => match crate::revert::revert_data_of(&e) {
                Some(data) => Err(ProofSystemRefused(format!(
                    "{}: Registry.verifyProof rejects a known-good risc0 3.2 receipt of this \
                     build's fibonacci guest (revert {}), so every fulfil would revert \
                     VerifierCallFailed ({}=1 skips this check)",
                    ps.label(),
                    crate::revert::decode(&data).name(),
                    risc0_preflight::SKIP_ENV
                ))
                .into()),
                None => Err(anyhow::Error::new(e).context("Registry.verifyProof preflight")),
            },
        }
    }

    /// `verify_proof_system` for the two Keccak STARK ids (plan risc0-full §7.1, simplified): the
    /// adapter reads the Facts registry this deployment pins (when it pins one: an unknown
    /// deployment's adapter is taken at its word, as its other contracts are), whose runtime is the
    /// pinned one; the single-leg adapter takes exactly the pinned 4-byte selector and names Facts as
    /// its native verifier; the hybrid wraps the audited risc0-ethereum v3.2 Groth16 verifier whose
    /// `SELECTOR()` is `groth16_prefix`. The hybrid never reads `risczero.groth16.v1`'s status.
    /// The adapters' runtimes are pinned per deployment (raw keccak, immutables filled), so a
    /// re-pointed adapter is refused.
    pub async fn verify_keccak_stark(
        &self,
        ps: ProofSystem,
        adapter: Address,
        groth16_prefix: [u8; 4],
    ) -> Result<KeccakStarkRoute> {
        use crate::pq_session::IKeccakStarkAdapter;
        let a = IKeccakStarkAdapter::new(adapter, &*self.provider);
        let pinned = keccak_stark_pins(self.chain_id, ps)?;
        if let Some((_, (single, hybrid))) = pinned {
            if !code_pins_skipped() {
                let want = if ps == ProofSystem::Risc0Hybrid {
                    hybrid
                } else {
                    single
                };
                let code = self
                    .provider
                    .get_code_at(adapter)
                    .await
                    .context("adapter code")?;
                if keccak256(&code) != want {
                    return Err(ProofSystemRefused(format!(
                        "{} adapter {adapter} is not this deployment's pinned adapter runtime",
                        ps.label()
                    ))
                    .into());
                }
            }
        }
        let facts = a.facts().call().await.context("adapter.facts()")?;
        if let Some(((want, codehash), _)) = pinned {
            if facts != want {
                return Err(ProofSystemRefused(format!(
                    "{} adapter {adapter} reads Facts {facts}, not this deployment's {want}",
                    ps.label()
                ))
                .into());
            }
            if !code_pins_skipped() {
                let code = self
                    .provider
                    .get_code_at(facts)
                    .await
                    .context("Facts code")?;
                if keccak256(&code) != codehash {
                    return Err(ProofSystemRefused(format!(
                        "{} Facts {facts} is not the pinned RiscZeroStarkFacts runtime",
                        ps.label()
                    ))
                    .into());
                }
            }
        } else if self
            .provider
            .get_code_at(facts)
            .await
            .context("Facts code")?
            .is_empty()
        {
            return Err(ProofSystemRefused(format!(
                "{} adapter {adapter} reads Facts {facts}, which has no code",
                ps.label()
            ))
            .into());
        }
        let native = a
            .nativeVerifier()
            .call()
            .await
            .context("adapter.nativeVerifier()")?;
        let selector = match ps {
            ProofSystem::Risc0KeccakStark => {
                let sel = a.SELECTOR().call().await.context("adapter.SELECTOR()")?;
                if sel.0 != pins::RISC0_KECCAK_STARK_SELECTOR {
                    return Err(ProofSystemRefused(format!(
                        "{} adapter SELECTOR() is 0x{} but the Keccak stage's parameters give 0x{}",
                        ps.label(),
                        alloy::hex::encode(sel),
                        alloy::hex::encode(pins::RISC0_KECCAK_STARK_SELECTOR)
                    ))
                    .into());
                }
                if native != facts {
                    return Err(ProofSystemRefused(format!(
                        "{} adapter's nativeVerifier() {native} is not its Facts {facts}",
                        ps.label()
                    ))
                    .into());
                }
                Some(sel.0)
            }
            ProofSystem::Risc0Hybrid => {
                if !code_pins_skipped() {
                    let pin = risc0_verifier_pin(groth16_prefix)
                        .map_err(|why| ProofSystemRefused(format!("{}: {why}", ps.label())))?;
                    let vcode = self
                        .provider
                        .get_code_at(native)
                        .await
                        .context("verifier code")?;
                    if keccak256(&vcode) != pin {
                        return Err(ProofSystemRefused(format!(
                            "{} Groth16 verifier {native} is not the audited risc0-ethereum v3.2 verifier",
                            ps.label()
                        ))
                        .into());
                    }
                }
                let sel = IRiscZeroSelectable::new(native, &*self.provider)
                    .SELECTOR()
                    .call()
                    .await
                    .context("verifier SELECTOR()")?;
                if sel.0 != groth16_prefix {
                    return Err(ProofSystemRefused(format!(
                        "{} Groth16 verifier SELECTOR() is 0x{} but zkminer's seals are prefixed 0x{}",
                        ps.label(),
                        alloy::hex::encode(sel),
                        alloy::hex::encode(groth16_prefix)
                    ))
                    .into());
                }
                None
            }
            _ => bail!("{} is not a Keccak STARK id", ps.label()),
        };
        Ok(KeccakStarkRoute {
            adapter,
            facts,
            selector,
        })
    }

    /// `verify_proof_system` for `sp1.groth16.v1` and `sp1.plonk.v1`: the adapter is that wrapper's
    /// audited SP1 adapter wrapping the audited circuit v6.1.0 verifier of the same wrapper, whose
    /// `VERIFIER_HASH()` is the pinned one and starts with `seal_prefix` (the first 4 bytes of every
    /// seal zkminer would send for it). The two SP1 adapters differ only in `name()`, so each id
    /// accepts only its own adapter over its own verifier.
    async fn verify_sp1(
        &self,
        ps: ProofSystem,
        adapter: Address,
        seal_prefix: [u8; 4],
    ) -> Result<Address> {
        let p = sp1_pins(ps).with_context(|| format!("{}: not an SP1 proof system", ps.label()))?;
        let native = IVerifierAdapter::new(adapter, &*self.provider)
            .nativeVerifier()
            .call()
            .await
            .context("adapter.nativeVerifier()")?;
        if !code_pins_skipped() {
            let acode = self
                .provider
                .get_code_at(adapter)
                .await
                .context("adapter code")?;
            if !adapter_matches(
                &acode,
                p.adapter_size,
                &p.adapter_immutables,
                p.adapter,
                native,
            ) {
                return Err(ProofSystemRefused(format!(
                    "{} adapter {adapter} is not the audited {}",
                    ps.label(),
                    p.adapter_name
                ))
                .into());
            }
            let vcode = self
                .provider
                .get_code_at(native)
                .await
                .context("verifier code")?;
            if keccak256(&vcode) != p.verifier {
                return Err(ProofSystemRefused(format!(
                    "{} native verifier {native} is not the audited SP1 circuit v6.1.0 {} verifier",
                    ps.label(),
                    p.wrapper
                ))
                .into());
            }
        }
        let hash = ISP1NativeVerifier::new(native, &*self.provider)
            .VERIFIER_HASH()
            .call()
            .await
            .context("verifier VERIFIER_HASH()")?;
        if hash != p.verifier_hash || hash[..4] != seal_prefix {
            return Err(ProofSystemRefused(format!(
                "{} verifier VERIFIER_HASH() is {hash} but zkminer's SP1 {} seals are prefixed 0x{} \
                 (circuit v6.1.0) — every proof would revert VerifierCallFailed",
                ps.label(),
                p.wrapper,
                alloy::hex::encode(seal_prefix)
            ))
            .into());
        }
        Ok(adapter)
    }
}

/// One SP1 wrapper's pins: its adapter and the native verifier that adapter must wrap.
struct Sp1Pins {
    wrapper: &'static str,
    adapter_name: &'static str,
    adapter: B256,
    adapter_size: usize,
    adapter_immutables: [usize; 3],
    verifier: B256,
    verifier_hash: B256,
}

/// The pins of an SP1 proof system, `None` for any other.
fn sp1_pins(ps: ProofSystem) -> Option<Sp1Pins> {
    match ps {
        ProofSystem::Sp1Groth16 => Some(Sp1Pins {
            wrapper: "Groth16",
            adapter_name: "SP1Groth16VerifierAdapter",
            adapter: pins::SP1_GROTH16_ADAPTER,
            adapter_size: pins::SP1_GROTH16_ADAPTER_SIZE,
            adapter_immutables: pins::SP1_GROTH16_ADAPTER_IMMUTABLES,
            verifier: pins::SP1_V6_1_0_GROTH16_VERIFIER,
            verifier_hash: pins::SP1_V6_1_0_GROTH16_VERIFIER_HASH,
        }),
        ProofSystem::Sp1Plonk => Some(Sp1Pins {
            wrapper: "PLONK",
            adapter_name: "SP1PlonkVerifierAdapter",
            adapter: pins::SP1_PLONK_ADAPTER,
            adapter_size: pins::SP1_PLONK_ADAPTER_SIZE,
            adapter_immutables: pins::SP1_PLONK_ADAPTER_IMMUTABLES,
            verifier: pins::SP1_V6_1_0_PLONK_VERIFIER,
            verifier_hash: pins::SP1_V6_1_0_PLONK_VERIFIER_HASH,
        }),
        ProofSystem::Risc0Groth16
        | ProofSystem::OpenVmHalo2
        | ProofSystem::Risc0KeccakStark
        | ProofSystem::Risc0Hybrid => None,
    }
}

/// Whether `code` is the pinned adapter wrapping `native` (`VerifierPins._adapterProblem`): exactly
/// `size` bytes, every immutable reference at `offsets` the left-padded `native`, and with them
/// zeroed the runtime keccak `pin`.
fn adapter_matches(
    code: &[u8],
    size: usize,
    offsets: &[usize],
    pin: B256,
    native: Address,
) -> bool {
    code.len() == size
        && immutables_are(code, offsets, B256::left_padding_from(native.as_slice()))
        && keccak_offsets_zeroed(code, offsets) == Some(pin)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The single-leg Keccak STARK selector is plan §4.3's formula over the stage's parameters.
    #[test]
    fn the_keccak_stark_selector_is_the_plans_formula() {
        use alloy::primitives::U256;
        use alloy::sol_types::SolValue;
        let u = |v: u64| U256::from(v);
        let encoded = (
            "hemiprove.risc0.keccak-stark.v1".to_string(),
            pins::RISC0_KECCAK_IDENTITY_CONTROL_ID,
            pins::RISC0_V3_2_CONTROL_ROOT,
            // po2, inverse rate, queries, query PoW bits, PoW bits at sites A and B, FRI arities.
            (u(17), u(16), u(17), u(32), u(8), u(8), u(16), u(16), u(8)),
        )
            .abi_encode_params();
        // `abi.encode(string, bytes32, bytes32, uint256 x 9)`: the nested tuple is static, so its
        // words sit inline, as the flat argument list's would.
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(&encoded);
        assert_eq!(digest[..4], pins::RISC0_KECCAK_STARK_SELECTOR);
        assert_eq!(pins::RISC0_KECCAK_STARK_SELECTOR, [0x0b, 0xd8, 0xee, 0x7e]);
    }

    #[test]
    fn the_adapters_immutables_must_all_be_its_verifier() {
        let verifier = B256::left_padding_from(&[0xAB; 20]);
        let mut code = vec![0u8; 200];
        for off in [10, 100] {
            code[off..off + 32].copy_from_slice(verifier.as_slice());
        }
        assert!(immutables_are(&code, &[10, 100], verifier));
        assert!(!immutables_are(
            &code,
            &[10, 100],
            B256::left_padding_from(&[0xCD; 20])
        ));
        code[100] ^= 1;
        assert!(
            !immutables_are(&code, &[10, 100], verifier),
            "one reference differs"
        );
        assert!(
            !immutables_are(&code, &[10, 190], verifier),
            "out of the code"
        );
    }

    #[test]
    fn masking_matches_core_runtime_pins() {
        // CoreRuntimePins.maskedKeccak zeroes every 32-byte window equal to the left-padded address
        // (a PUSH32 of the `__self` immutable), and nothing else: a bare 20-byte occurrence (not
        // preceded by 12 zero bytes) stays, so it makes the hash differ from the pin (fail closed).
        let me = Address::repeat_byte(0xAB);
        let word = B256::left_padding_from(me.as_slice());
        let mut code = vec![0x60, 0x80, 0x7f];
        code.extend_from_slice(word.as_slice()); // PUSH32 __self
        code.extend_from_slice(&[0x5b, 0x01]);
        let bare = code.len();
        code.extend_from_slice(me.as_slice()); // a bare 20-byte occurrence
        code.extend_from_slice(&[0x7f]);
        let second = code.len();
        code.extend_from_slice(word.as_slice()); // PUSH32 __self again
        let mut expect = code.clone();
        expect[3..35].fill(0);
        expect[second..second + 32].fill(0);
        assert_eq!(masked_keccak(&code, me), keccak256(&expect));
        assert_eq!(
            &expect[bare..bare + 20],
            me.as_slice(),
            "the bare occurrence is kept"
        );
        assert_ne!(masked_keccak(&code, me), keccak256(&code));
        // Another address masks nothing.
        assert_eq!(
            masked_keccak(&code, Address::repeat_byte(0xCD)),
            keccak256(&code)
        );
    }

    #[test]
    fn an_adapter_must_be_exactly_its_pinned_size() {
        let verifier = Address::repeat_byte(0xAB);
        let word = B256::left_padding_from(verifier.as_slice());
        let mut code = vec![0x5bu8; 100];
        code[10..42].copy_from_slice(word.as_slice());
        let pin = keccak_offsets_zeroed(&code, &[10]).unwrap();
        assert!(adapter_matches(&code, 100, &[10], pin, verifier));
        assert!(!adapter_matches(&code, 101, &[10], pin, verifier), "size");
        assert!(
            !adapter_matches(&code, 100, &[10], pin, Address::repeat_byte(0xCD)),
            "verifier"
        );
        let mut longer = code.clone();
        longer.push(0);
        assert!(!adapter_matches(&longer, 100, &[10], pin, verifier));
    }

    #[test]
    fn each_sp1_wrapper_has_its_own_pins() {
        let g = sp1_pins(ProofSystem::Sp1Groth16).unwrap();
        let p = sp1_pins(ProofSystem::Sp1Plonk).unwrap();
        // The seal prefixes of handoff §3: Groth16 0x4388a21c (356 B), PLONK 0x5a093a2f (964 B).
        assert_eq!(g.verifier_hash[..4], [0x43, 0x88, 0xa2, 0x1c]);
        assert_eq!(p.verifier_hash[..4], [0x5a, 0x09, 0x3a, 0x2f]);
        assert_ne!(g.adapter, p.adapter);
        assert_ne!(g.verifier, p.verifier);
        assert!(sp1_pins(ProofSystem::Risc0Groth16).is_none());
        assert!(sp1_pins(ProofSystem::OpenVmHalo2).is_none());
    }

    #[test]
    fn offset_zeroing_rejects_out_of_range() {
        let code = vec![1u8; 64];
        assert!(keccak_offsets_zeroed(&code, &[32]).is_some());
        assert!(keccak_offsets_zeroed(&code, &[33]).is_none());
    }

    /// The risc0 verifier pin follows the seal selector: 3.2's is the risc0-ethereum v3.2.0
    /// verifier's (a placeholder until it is deployed, refused meanwhile), and 3.1, 3.0 and anything
    /// else is refused with a reason.
    #[test]
    fn the_risc0_verifier_pin_follows_the_selector() {
        assert_eq!(pins::RISC0_V3_2_SELECTOR, [0x2f, 0x34, 0xb7, 0x62]);
        assert_eq!(pins::RISC0_V3_1_SELECTOR, [0xe7, 0x1e, 0x66, 0x20]);
        match pins::RISC0_V3_2_GROTH16_VERIFIER {
            Some(pin) => {
                assert_eq!(risc0_verifier_pin(pins::RISC0_V3_2_SELECTOR), Ok(pin));
                assert_eq!(
                    risc0_verifier_pin_notice(pins::RISC0_V3_2_SELECTOR, false),
                    None
                );
            }
            None => {
                // The placeholder refuses, saying so, and the startup notice says it too.
                let why = risc0_verifier_pin(pins::RISC0_V3_2_SELECTOR).unwrap_err();
                assert_eq!(why, risc0_v3_2_pin_pending());
                for needed in ["0x2f34b762", "v3.2", "GHSA-2hwm-f3w3-mqh4", "refused"] {
                    assert!(why.contains(needed), "{needed:?} missing from: {why}");
                }
                assert_eq!(
                    risc0_verifier_pin_notice(pins::RISC0_V3_2_SELECTOR, false),
                    Some(why)
                );
            }
        }
        // 3.1 and 3.0 seals: refused, saying why and what to do.
        for (sel, refused, version) in [
            (
                pins::RISC0_V3_1_SELECTOR,
                risc0_v3_1_refused(),
                "0xe71e6620",
            ),
            (
                pins::RISC0_V3_0_SELECTOR,
                risc0_v3_0_refused(),
                "0x73c457ba",
            ),
        ] {
            let old = risc0_verifier_pin(sel).unwrap_err();
            assert_eq!(old, refused);
            for needed in [
                version,
                "0x2f34b762",
                "3.2",
                "GHSA-2hwm-f3w3-mqh4",
                "refused",
                "risc0_groth16_selector",
            ] {
                assert!(old.contains(needed), "{needed:?} missing from: {old}");
            }
            assert_eq!(risc0_verifier_pin_notice(sel, false), Some(old));
        }
        // Skipped code pins: no notice (the operator opted out of every code check).
        assert_eq!(
            risc0_verifier_pin_notice(pins::RISC0_V3_0_SELECTOR, true),
            None
        );
        // Any other selector: no pin.
        let other = risc0_verifier_pin([0xde, 0xad, 0xbe, 0xef]).unwrap_err();
        assert!(other.contains("0xdeadbeef"), "{other}");
        assert!(risc0_verifier_pin_notice([0xde, 0xad, 0xbe, 0xef], false).is_some());
    }

    /// PLACEHOLDERS: fails until every risc0 3.2 pin that waits on a deployment is filled in. Each
    /// refuses its proof systems meanwhile (see the pins), so a build with one ships a miner that
    /// claims no job of them; this test is the reminder that keeps such a build out of a release.
    #[test]
    fn no_risc0_3_2_pin_is_a_placeholder() {
        let mut pending: Vec<String> = Vec::new();
        if pins::RISC0_V3_2_GROTH16_VERIFIER.is_none() {
            pending.push(
                "pins::RISC0_V3_2_GROTH16_VERIFIER: the runtime keccak of the risc0-ethereum v3.2.0 \
                 RiscZeroGroth16Verifier routed by risczero.groth16.v1"
                    .into(),
            );
        }
        for d in [&HEMI_TESTNET_743111] {
            if let Risc0StarkPins::Pending(why) = d.risc0_stark {
                pending.push(format!(
                    "{}.risc0_stark: the risc0 3.2 Facts registry (address, runtime keccak) and the \
                     two Keccak STARK adapters' runtime keccaks ({why})",
                    d.name
                ));
            }
        }
        assert!(
            pending.is_empty(),
            "risc0 3.2 pins still placeholders: {pending:#?}"
        );
    }

    /// A placeholder Keccak STARK pin refuses both ids, before any RPC; an unknown deployment pins
    /// nothing (its adapters are taken at their word).
    #[test]
    fn a_pending_keccak_stark_pin_refuses_both_ids() {
        for ps in [ProofSystem::Risc0KeccakStark, ProofSystem::Risc0Hybrid] {
            match HEMI_TESTNET_743111.risc0_stark {
                Risc0StarkPins::Pending(why) => {
                    let e = keccak_stark_pins(743111, ps).unwrap_err();
                    assert!(e.0.contains(why) && e.0.contains(ps.label()), "{e}");
                }
                Risc0StarkPins::Pinned { facts, adapters } => {
                    assert_eq!(
                        keccak_stark_pins(743111, ps).unwrap(),
                        Some((facts, adapters))
                    );
                }
            }
            assert_eq!(keccak_stark_pins(31337, ps).unwrap(), None);
        }
    }

    #[test]
    fn the_743111_deployment_is_known() {
        let k = known_deployment(743111).expect("743111 known");
        assert_eq!(k.scan_from_block, 7_226_094);
        assert_eq!(
            k.router,
            address!("D931725db336B57dBB9A3123F2238A4FE3c6Ed58")
        );
        assert_ne!(
            k.router,
            address!("E1a492Dc6D57fCC2B6deb5B64087E69666cA470e"),
            "the 2026-10-29 stack is abandoned"
        );
        assert_eq!(
            k.staking,
            address!("F3498fCF729Eb7d4E0323880e4E6aD1EB6da2e2D")
        );
        assert_eq!(
            k.registry,
            address!("A80D9172931521f9bce0491C6374A5f28e79f10F")
        );
        assert_eq!(
            k.program_registry,
            address!("eBB9Fb9B82f80518f74725eFc2f3FD24ded7695D")
        );
        assert_eq!(
            k.token,
            address!("46955EdCF61b23a8c0b0d71428A9F1C07Bbf36cc")
        );
        assert!(
            known_deployment(43111).is_none(),
            "mainnet has no deployment yet"
        );
        for (what, a) in ABANDONED_743111 {
            assert!(
                ![k.router, k.staking, k.registry, k.program_registry, k.token].contains(&a),
                "{what} {a} is both live and abandoned"
            );
        }
    }

    /// The 2026-10-29 stack is refused as abandoned, with what to do; the live one and other chains
    /// are not.
    #[test]
    fn the_abandoned_stack_is_refused() {
        let old_router = address!("E1a492Dc6D57fCC2B6deb5B64087E69666cA470e");
        let why = abandoned_stack_refusal(743111, &[("hemi_prove (router)", old_router)])
            .expect("refused");
        for needed in [
            "ABANDONED",
            "2026-10-29 router",
            "0xE1a492Dc6D57fCC2B6deb5B64087E69666cA470e",
            "0xD931725db336B57dBB9A3123F2238A4FE3c6Ed58",
            "Delete [contracts]",
            "filled from the built-in deployment",
        ] {
            assert!(why.contains(needed), "{needed:?} missing from: {why}");
        }
        assert!(!why.contains("--force"), "{why}");
        let old_token = address!("60525eEBB1BD630Fb093d433675E28221DE1E698");
        assert!(abandoned_stack_refusal(743111, &[("hemi_token", old_token)]).is_some());
        let k = &HEMI_TESTNET_743111;
        assert_eq!(
            abandoned_stack_refusal(
                743111,
                &[
                    ("r", k.router),
                    ("s", k.staking),
                    ("g", k.registry),
                    ("t", k.token)
                ]
            ),
            None
        );
        assert_eq!(abandoned_stack_refusal(31337, &[("r", old_router)]), None);
    }

    /// The built-in contracts an empty `[contracts]` is filled from are the known deployments'
    /// addresses, chain for chain, so the fill can never name what `verify_deployment` refuses.
    #[test]
    fn the_config_fill_is_the_known_deployment() {
        for chain_id in [43111, 743111, 31337] {
            let k = known_deployment(chain_id);
            let b = zkminer_config::builtin_contracts(chain_id);
            assert_eq!(k.is_some(), b.is_some(), "chain {chain_id}");
            if let (Some(k), Some(b)) = (k, b) {
                assert_eq!(
                    deployment_mismatches(
                        k,
                        [b.router, b.staking, b.registry, b.token, b.program_registry]
                    ),
                    Vec::<String>::new()
                );
            }
        }
        assert_eq!(
            HEMI_TESTNET_743111.router,
            address!("D931725db336B57dBB9A3123F2238A4FE3c6Ed58")
        );
    }

    /// A `[contracts]` that differs from the known deployment is still refused, field by field, and
    /// the refusal says to delete the table (it is filled from the deployment), not to rewrite the
    /// whole config with `init --force`.
    #[test]
    fn a_mismatched_contracts_table_is_refused_with_delete_advice() {
        let k = &HEMI_TESTNET_743111;
        let live = [k.router, k.staking, k.registry, k.token, k.program_registry];
        assert!(deployment_mismatches(k, live).is_empty());
        let mut other = live;
        other[1] = Address::repeat_byte(0x11);
        other[4] = Address::ZERO;
        let m = deployment_mismatches(k, other);
        assert_eq!(m.len(), 2, "{m:?}");
        assert!(m[0].starts_with("hemi_prove_staking is 0x1111"), "{m:?}");
        assert!(m[1].starts_with("program_registry is 0x0000"), "{m:?}");
        let why = mismatch_refusal(k, &m);
        assert!(
            why.contains("delete [contracts]")
                && why.contains("filled from the built-in deployment")
                && why.contains("ZKMINER_ALLOW_UNKNOWN_DEPLOYMENT=1")
                && !why.contains("--force"),
            "{why}"
        );
    }

    /// Cross-check every pin against the contracts repo's own pin files (`script/lib/
    /// ReleaseCorePins.sol`, `script/lib/VerifierPins.sol`) when a checkout of it is named by
    /// `ZKMINER_CONTRACTS_REPO` (at commit 8e1808b, or 3bc441d). Each pin value must appear in one of
    /// the two files, and each adapter's runtime size next to its name. Without the variable the test only reports that it did not run.
    #[test]
    fn the_pins_match_the_contracts_repo() {
        let Ok(repo) = std::env::var("ZKMINER_CONTRACTS_REPO") else {
            eprintln!("SKIPPED: set ZKMINER_CONTRACTS_REPO to a contracts checkout at 8e1808b");
            return;
        };
        let mut text = String::new();
        for f in [
            "script/lib/ReleaseCorePins.sol",
            "script/lib/VerifierPins.sol",
        ] {
            let path = std::path::Path::new(&repo).join(f);
            text += &std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
                .to_ascii_lowercase();
        }
        let mut want: Vec<(String, B256)> = vec![
            ("ERC1967_PROXY".into(), pins::ERC1967_PROXY),
            ("ROUTER_IMPL".into(), pins::ROUTER_IMPL),
            ("STAKING_IMPL".into(), pins::STAKING_IMPL),
            ("REGISTRY_IMPL".into(), pins::REGISTRY_IMPL),
            ("PROGRAM_REGISTRY_IMPL".into(), pins::PROGRAM_REGISTRY_IMPL),
            ("RISC0_GROTH16_ADAPTER".into(), pins::RISC0_GROTH16_ADAPTER),
            ("SP1_GROTH16_ADAPTER".into(), pins::SP1_GROTH16_ADAPTER),
            (
                "SP1_V6_1_0_GROTH16_VERIFIER".into(),
                pins::SP1_V6_1_0_GROTH16_VERIFIER,
            ),
            (
                "SP1_V6_1_0_GROTH16_VERIFIER_HASH".into(),
                pins::SP1_V6_1_0_GROTH16_VERIFIER_HASH,
            ),
            ("SP1_PLONK_ADAPTER".into(), pins::SP1_PLONK_ADAPTER),
            (
                "SP1_V6_1_0_PLONK_VERIFIER".into(),
                pins::SP1_V6_1_0_PLONK_VERIFIER,
            ),
            (
                "SP1_V6_1_0_PLONK_VERIFIER_HASH".into(),
                pins::SP1_V6_1_0_PLONK_VERIFIER_HASH,
            ),
        ];
        want.extend(pins::FACETS.iter().map(|(n, h)| (n.to_string(), *h)));
        // The risc0 3.2 verifier, once its placeholder is filled (`no_risc0_3_2_pin_is_a_placeholder`).
        if let Some(pin) = pins::RISC0_V3_2_GROTH16_VERIFIER {
            want.push(("RISC0_V3_2_GROTH16_VERIFIER".into(), pin));
        }
        let missing: Vec<String> = want
            .iter()
            .filter(|(_, h)| !text.contains(&format!("{h:x}")))
            .map(|(n, h)| format!("{n} {h}"))
            .collect();
        assert!(
            missing.is_empty(),
            "pins absent from the repo's pin files: {missing:#?}"
        );
        for (name, size) in [
            (
                "risc_zero_groth16_verifier_adapter_size",
                pins::RISC0_GROTH16_ADAPTER_SIZE,
            ),
            (
                "sp1_groth16_verifier_adapter_size",
                pins::SP1_GROTH16_ADAPTER_SIZE,
            ),
            (
                "sp1_plonk_verifier_adapter_size",
                pins::SP1_PLONK_ADAPTER_SIZE,
            ),
        ] {
            assert!(
                text.contains(&format!("{name} = {size};")),
                "{name} = {size} absent from VerifierPins.sol"
            );
        }
    }

    /// The preflight receipt is a 260-byte risc0 3.2 seal and its call is `Registry.verifyProof`
    /// (selector 0xd1140f23, handoff Appendix A).
    #[test]
    fn the_risc0_preflight_receipt_is_a_3_2_seal() {
        use alloy::sol_types::SolCall;
        let seal = risc0_preflight::seal();
        assert_eq!(seal.len(), 260);
        assert_eq!(seal[..4], pins::RISC0_V3_2_SELECTOR);
        assert_eq!(
            risc0_preflight::IRegistryVerify::verifyProofCall::SELECTOR,
            [0xd1, 0x14, 0x0f, 0x23]
        );
    }

    /// The startup verification against the LIVE 743111 deployment, read-only, through a watch-only
    /// client (no key; its transport refuses every send). It runs what `zkminer run` checks before
    /// claiming — the chain id, the addresses, the wiring and the core code pins — then every proof
    /// system's adapter and verifier, SP1 PLONK included (which `run` does not serve), with the seal
    /// prefixes of handoff §3.
    ///
    /// `cargo test -p zkminer-chain --lib -- --ignored --nocapture live_743111`; set
    /// `ZKMINER_LIVE_RPC` for another endpoint than the public testnet RPC.
    #[tokio::test]
    #[ignore = "reads the live Hemi testnet"]
    async fn live_743111_deployment_verifies() {
        let k = &HEMI_TESTNET_743111;
        let mut config = zkminer_config::ZkMinerConfig::default();
        config.chain.rpc_url = std::env::var("ZKMINER_LIVE_RPC")
            .unwrap_or_else(|_| "https://testnet.rpc.hemi.network/rpc".into());
        config.chain.chain_id = k.chain_id;
        config.contracts.hemi_prove = k.router.to_string();
        config.contracts.hemi_prove_staking = k.staking.to_string();
        config.contracts.hemi_prove_registry = k.registry.to_string();
        config.contracts.hemi_token = k.token.to_string();
        config.contracts.program_registry = k.program_registry.to_string();
        let client = ChainClient::new_watch_only(&config, Address::ZERO)
            .await
            .expect("connect (the chain id is checked here)");
        assert_eq!(client.chain_id, 743111);
        assert!(!code_pins_skipped(), "unset ZKMINER_SKIP_CODE_PINS");
        for line in client.verify_deployment().await.expect("verify_deployment") {
            println!("deployment: {line}");
        }
        for (ps, prefix) in [
            (ProofSystem::Risc0Groth16, pins::RISC0_V3_2_SELECTOR),
            (ProofSystem::Sp1Groth16, [0x43, 0x88, 0xa2, 0x1c]),
            (ProofSystem::Sp1Plonk, [0x5a, 0x09, 0x3a, 0x2f]),
        ] {
            let adapter = client
                .verify_proof_system(ps, prefix)
                .await
                .unwrap_or_else(|e| panic!("{}: {e:#}", ps.label()));
            println!(
                "{}: adapter {adapter} is the pinned adapter over the pinned verifier, seal prefix 0x{}",
                ps.label(),
                alloy::hex::encode(prefix)
            );
        }
        // OpenVM Halo2 is not registered at launch.
        let (adapter, status) = client
            .adapter_entry(ProofSystem::OpenVmHalo2)
            .await
            .unwrap();
        println!(
            "{}: adapter {adapter}, status {status}",
            ProofSystem::OpenVmHalo2.label()
        );
    }
}
