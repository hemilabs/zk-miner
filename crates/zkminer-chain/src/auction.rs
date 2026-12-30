//! Rust mirror of `AuctionMath.sol` and `SlashLib.sol` — matching Solidity exactly.

use alloy::primitives::U256;

/// Curve types matching the Solidity `CurveType` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CurveType {
    Linear = 0,
    Quadratic = 1,
}

impl CurveType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Linear),
            1 => Some(Self::Quadratic),
            _ => None,
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Constants (matching Constants.sol)
// ──────────────────────────────────────────────────────────────────────────────

pub const GLOBAL_DEFAULT_COLLATERAL_BPS: u64 = 15000; // 150%
/// Upper bound of a job's snapshotted release penalty (governance bounds 1%..30% on v2; the
/// live default is 5% of the lock's collateral — read a job's own value with `getJobSnapshots`).
pub const RELEASE_PENALTY_BPS: u64 = 3000; // 30% max
pub const SLASH_BURN_BPS: u64 = 6500; // 65%
pub const SLASH_BONUS_BPS: u64 = 3300; // 33%
pub const SLASH_KEEPER_BPS: u64 = 200; // 2%
pub const MIN_KEEPER_REWARD: u128 = 500_000_000_000_000_000; // 0.5e18
pub const TIMESTAMP_SLACK: u64 = 30;
/// The live default release penalty: 5% of the lock's collateral, burned.
pub const RELEASE_PENALTY_FLOOR_BPS: u64 = 500; // 5%

/// `PROVER_GRACE` (Constants.sol): a lock's prover may still FULFIL while job-local time is at or
/// before `lockDeadline + PROVER_GRACE`, and RELEASE strictly before it; the slash opens 31 s after
/// (`slashOpensAt = lockDeadline + PROVER_GRACE + 31`). `lockDeadline` here is the EFFECTIVE
/// (pause-credited) deadline from `getJobStatusView`.
pub const PROVER_GRACE_SECS: u64 = 30 * 60;

/// A proof system registered on HemiProve v2. Each id names its zkVM AND the wrapper of its seals,
/// and one id never accepts another wrapper's seal: an SP1 program's vkey (programId) is the same
/// under both SP1 ids, but a Groth16 seal on a PLONK job reverts (`VerifierCallFailed`). The id is
/// `keccak256(label)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofSystem {
    Risc0Groth16,
    Sp1Groth16,
    Sp1Plonk,
    /// Not registered on 743111 at launch; joins by a timelock op after Day 1.
    OpenVmHalo2,
    /// RISC Zero's hash-based final stage, single leg (plan risc0-full §6.1): the Keccak identity
    /// stage's receipt verified on chain by the Facts registry, the fulfil carrying only the
    /// adapter's 4-byte selector. The fact must exist before the fulfil.
    Risc0KeccakStark,
    /// The hybrid of today's Groth16 seal (260 bytes, as `risczero.groth16.v1`) and the Keccak
    /// stage's fact: both legs must accept.
    Risc0Hybrid,
}

impl ProofSystem {
    pub const ALL: [ProofSystem; 6] = [
        ProofSystem::Risc0Groth16,
        ProofSystem::Sp1Groth16,
        ProofSystem::Sp1Plonk,
        ProofSystem::OpenVmHalo2,
        ProofSystem::Risc0KeccakStark,
        ProofSystem::Risc0Hybrid,
    ];

    /// The registry label whose keccak256 is the `proofSystemId`.
    pub fn label(self) -> &'static str {
        match self {
            ProofSystem::Risc0Groth16 => "risczero.groth16.v1",
            ProofSystem::Sp1Groth16 => "sp1.groth16.v1",
            ProofSystem::Sp1Plonk => "sp1.plonk.v1",
            ProofSystem::OpenVmHalo2 => "openvm.halo2.v1",
            ProofSystem::Risc0KeccakStark => "risczero.keccak-stark.v1.r2",
            ProofSystem::Risc0Hybrid => "risczero.groth16+keccak-stark.v1.r2",
        }
    }

    /// The on-chain `proofSystemId` (`keccak256(label)`).
    pub fn id(self) -> alloy::primitives::B256 {
        alloy::primitives::keccak256(self.label())
    }

    /// Identify a job's proof system from its `proofSystemId`. `None` for anything else — including
    /// the RETIRED ids (`risczero.v1`, `sp1.v1`, `openvm.v1`), which the v2 router refuses at submit,
    /// and `CUSTOM_VERIFIER`.
    pub fn from_id(id: alloy::primitives::B256) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.id() == id)
    }

    /// The zkVM backend (worker family) that produces this system's proofs.
    pub fn backend(self) -> &'static str {
        match self {
            ProofSystem::Risc0Groth16
            | ProofSystem::Risc0KeccakStark
            | ProofSystem::Risc0Hybrid => "risc0",
            ProofSystem::Sp1Groth16 | ProofSystem::Sp1Plonk => "sp1",
            ProofSystem::OpenVmHalo2 => "openvm",
        }
    }

    /// Whether this id's proof ends in the Keccak identity stage's fact on chain (a session
    /// uploaded to the Facts registry before the fulfil).
    pub fn needs_keccak_stark(self) -> bool {
        matches!(
            self,
            ProofSystem::Risc0KeccakStark | ProofSystem::Risc0Hybrid
        )
    }

    /// Whether this id's fulfil carries today's 260-byte RISC Zero Groth16 seal.
    pub fn carries_risc0_groth16(self) -> bool {
        matches!(self, ProofSystem::Risc0Groth16 | ProofSystem::Risc0Hybrid)
    }
}

/// `risczero.keccak-stark.v1.r2`.
pub fn risc_zero_keccak_stark_v1_id() -> alloy::primitives::B256 {
    ProofSystem::Risc0KeccakStark.id()
}

/// `risczero.groth16+keccak-stark.v1.r2`.
pub fn risc_zero_hybrid_v1_id() -> alloy::primitives::B256 {
    ProofSystem::Risc0Hybrid.id()
}

/// `risczero.groth16.v1`.
pub fn risc_zero_groth16_v1_id() -> alloy::primitives::B256 {
    ProofSystem::Risc0Groth16.id()
}

/// `sp1.groth16.v1`.
pub fn sp1_groth16_v1_id() -> alloy::primitives::B256 {
    ProofSystem::Sp1Groth16.id()
}

/// `sp1.plonk.v1`.
pub fn sp1_plonk_v1_id() -> alloy::primitives::B256 {
    ProofSystem::Sp1Plonk.id()
}

/// `openvm.halo2.v1`.
pub fn openvm_halo2_v1_id() -> alloy::primitives::B256 {
    ProofSystem::OpenVmHalo2.id()
}

/// Either SP1 id: a program's vkey, ELF, cycles and journal are identical under both, only the seal
/// wrapper differs. Use this wherever the question is about the PROGRAM (e.g. its registry
/// `elf_hash` requirement), not about the seal.
pub fn is_sp1_id(id: alloy::primitives::B256) -> bool {
    id == sp1_groth16_v1_id() || id == sp1_plonk_v1_id()
}

/// Compute keccak256("custom") at runtime (`CUSTOM_VERIFIER`; zkminer does not serve these).
pub fn custom_verifier_id() -> alloy::primitives::B256 {
    alloy::primitives::keccak256("custom")
}

// ──────────────────────────────────────────────────────────────────────────────
// Auction Price Computation (mirrors AuctionMath.computePrice)
// ──────────────────────────────────────────────────────────────────────────────

/// Computes the current Dutch auction price.
/// Exact mirror of `AuctionMath.computePrice` in Solidity.
pub fn compute_price(
    min_price: u128,
    max_price: u128,
    ramp_up_period: u64,
    curve_type: CurveType,
    elapsed: u64,
) -> u128 {
    // Fixed price
    if min_price == max_price {
        return max_price;
    }
    // Past ramp period → max price
    if elapsed >= ramp_up_period {
        return max_price;
    }

    // The arguments can be an endpoint's answer: a minimum above the maximum (which the contract
    // refuses) is a range of nothing, not a subtraction that overflows.
    let range = max_price.saturating_sub(min_price);
    let elapsed = elapsed as u128;
    let period = ramp_up_period as u128;

    match curve_type {
        CurveType::Linear => {
            // price = min + (max - min) * elapsed / period
            // Use U256 to avoid u128 overflow (uint96 * uint40 = 2^136 > 2^128)
            let r = U256::from(range);
            let e = U256::from(elapsed);
            let p = U256::from(period);
            min_price + (r * e / p).to::<u128>()
        }
        CurveType::Quadratic => {
            // price = min + (max - min) * elapsed^2 / period^2
            // Use U256 to avoid u128 overflow on large ranges
            let r = U256::from(range);
            let e = U256::from(elapsed);
            let p = U256::from(period);
            let result = r * e * e / (p * p);
            min_price + result.to::<u128>()
        }
    }
}

/// Computes the speed premium bonus.
/// Mirror of `AuctionMath.computeSpeedBonus` for the values the contract holds (a time remaining
/// within the timeout, so a bonus within the premium). The arguments can be an endpoint's answer:
/// a time remaining far past the timeout saturates at `u128::MAX` instead of panicking in the
/// conversion.
pub fn compute_speed_bonus(
    speed_premium: u128,
    effective_time_remaining: u64,
    fulfillment_timeout: u64,
) -> u128 {
    if speed_premium == 0 || fulfillment_timeout == 0 {
        return 0;
    }
    // Use U256 to avoid u128 overflow for large speed_premium * time
    let product = U256::from(speed_premium) * U256::from(effective_time_remaining as u128);
    (product / U256::from(fulfillment_timeout as u128)).saturating_to::<u128>()
}

/// Computes collateral using ceiling division.
/// Exact mirror of `AuctionMath.computeCollateral`.
pub fn compute_collateral(
    settled_price: u128,
    effective_collateral_bps: u64,
    min_collateral_amount: u128,
) -> u128 {
    // Compute entirely in U256 to avoid overflow, then convert final result
    let product = U256::from(settled_price) * U256::from(effective_collateral_bps as u128);
    // Ceiling division in U256: (n == 0) ? 0 : (n - 1) / d + 1
    let raw_u256 = if product.is_zero() {
        U256::ZERO
    } else {
        (product - U256::from(1u128)) / U256::from(10000u128) + U256::from(1u128)
    };
    // `.to::<u128>()` PANICS on overflow. settled_price and effective_collateral_bps
    // are both derived from submitter-controlled AuctionConfig fields (uint96 price, lockCollateralBps
    // cast from uint96), so their product / 10000 can exceed u128 and panic the brain tick. Those
    // fields are attacker-controlled, so this must not be able to crash the miner. Saturate to
    // u128::MAX instead: the result then trips the "unaffordable" path below and the job is skipped
    // (it would revert CollateralOverflow on-chain anyway), rather than crashing the miner.
    let raw: u128 = if raw_u256 > U256::from(u128::MAX) {
        u128::MAX
    } else {
        raw_u256.to::<u128>()
    };
    // Apply the min-collateral floor FIRST, then the overflow check — mirroring the
    // contract's computeCollateral order (it maxes the floor in, then require()s the
    // result <= uint96::max, reverting "CollateralOverflow"). Doing the floor first
    // means a min_collateral_amount that itself exceeds the u96 ceiling is correctly
    // reported as unaffordable (the contract would revert), instead of slipping
    // through as a finite "affordable" value and triggering a guaranteed-revert claim.
    let floored = raw.max(min_collateral_amount);
    // Return an effectively-unaffordable amount so the evaluator SKIPS the job instead
    // of paying gas for a guaranteed-revert claim. (This value is never summed once
    // skipped — the evaluator gates on availability before reserving collateral.)
    const U96_MAX: u128 = (1u128 << 96) - 1;
    if floored > U96_MAX {
        return u128::MAX;
    }
    floored
}

/// Ceiling division. Returns 0 for n == 0.
pub fn ceil_div(n: u128, d: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    (n - 1) / d + 1
}

// ──────────────────────────────────────────────────────────────────────────────
// Slash / Release Penalty (mirrors SlashLib)
// ──────────────────────────────────────────────────────────────────────────────

/// Computes the slash split using the residual method with keeper floor.
/// Returns (keeper_reward, burn_amount, bonus_portion).
pub fn compute_slash_split(locked_collateral: u128) -> (u128, u128, u128) {
    let total = locked_collateral;

    // Keeper floor: max(MIN_KEEPER_REWARD, collateral * 2%)
    let mut keeper_reward = (U256::from(total) * U256::from(SLASH_KEEPER_BPS as u128)
        / U256::from(10000u128))
    .to::<u128>();
    if keeper_reward < MIN_KEEPER_REWARD {
        keeper_reward = MIN_KEEPER_REWARD;
    }
    // Cap at total
    if keeper_reward > total {
        keeper_reward = total;
    }

    // Remaining split proportionally between burn and bonus
    let remaining = total - keeper_reward;
    let burn_amount =
        remaining * SLASH_BURN_BPS as u128 / (SLASH_BURN_BPS + SLASH_BONUS_BPS) as u128;
    let bonus_portion = remaining - burn_amount;

    (keeper_reward, burn_amount, bonus_portion)
}

/// Computes the time-scaled voluntary release penalty.
/// Note: Uses `current_timestamp` instead of `block.timestamp` since we're off-chain.
pub fn compute_release_penalty(
    locked_collateral: u128,
    fulfillment_timeout: u64,
    lock_deadline: u64,
    current_timestamp: u64,
) -> u128 {
    let total = locked_collateral;

    if fulfillment_timeout == 0 {
        // Avoid division by zero; return floor penalty
        let min_penalty = (U256::from(total) * U256::from(RELEASE_PENALTY_FLOOR_BPS as u128)
            / U256::from(10000u128))
        .to::<u128>();
        return std::cmp::min(min_penalty, total);
    }

    // Time remaining until deadline
    let time_remaining = if lock_deadline > current_timestamp {
        let remaining = lock_deadline - current_timestamp;
        std::cmp::min(remaining as u128, fulfillment_timeout as u128)
    } else {
        0u128
    };

    // Scale penalty by time remaining (use U256 to avoid overflow)
    let scaled_penalty =
        (U256::from(total) * U256::from(RELEASE_PENALTY_BPS as u128) * U256::from(time_remaining)
            / (U256::from(fulfillment_timeout as u128) * U256::from(10000u128)))
        .to::<u128>();

    // 5% floor
    let min_penalty = (U256::from(total) * U256::from(RELEASE_PENALTY_FLOOR_BPS as u128)
        / U256::from(10000u128))
    .to::<u128>();

    let penalty = std::cmp::max(scaled_penalty, min_penalty);
    std::cmp::min(penalty, total)
}

/// Estimate the total prover reward for a job: `(net_payout, protocol_fee, speed_bonus)`. The
/// amounts can be an endpoint's answer, so the sums and the fee saturate at `u128::MAX` rather
/// than overflow (a panic in a debug build, a wrapped, small-looking reward in a release one).
pub fn estimate_prover_reward(
    settled_price: u128,
    bonus_amount: u128,
    speed_premium: u128,
    time_remaining: u64,
    fulfillment_timeout: u64,
    fee_rate_bps: u16,
) -> (u128, u128, u128) {
    let speed_bonus = compute_speed_bonus(speed_premium, time_remaining, fulfillment_timeout);

    let gross = settled_price
        .saturating_add(bonus_amount)
        .saturating_add(speed_bonus);
    // Protocol fee is on settled_price only (matching Solidity contract)
    let protocol_fee = (U256::from(settled_price) * U256::from(fee_rate_bps as u128)
        / U256::from(10000u128))
    .saturating_to::<u128>();
    let net_payout = gross.saturating_sub(protocol_fee);

    (net_payout, protocol_fee, speed_bonus)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_collateral_saturates_instead_of_panicking() {
        // Submitter-controlled extremes: a huge settled_price and a large bps whose
        // product/10000 exceeds u128. Must return the unaffordable sentinel, not panic.
        let got = compute_collateral(u128::MAX, u64::MAX, 0);
        assert_eq!(
            got,
            u128::MAX,
            "overflowing collateral must saturate to unaffordable"
        );
        // A huge min-collateral floor is likewise reported unaffordable, not panicked.
        assert_eq!(compute_collateral(0, 0, u128::MAX), u128::MAX);
        // Sanity: a normal case still computes a finite, affordable value.
        let normal = compute_collateral(1_000_000_000_000_000_000u128, 15000, 0);
        assert!(normal > 0 && normal < u128::MAX);
    }

    /// Amounts and times an endpoint could answer with never panic or wrap the reward
    /// arithmetic: they saturate.
    #[test]
    fn reward_arithmetic_saturates_on_extreme_values() {
        // A time remaining far past the timeout: the quotient does not fit a u128.
        assert_eq!(compute_speed_bonus(u128::MAX, u64::MAX, 1), u128::MAX);
        assert_eq!(compute_speed_bonus(u128::MAX, 2, 1), u128::MAX);
        // The contract's range: the whole premium at the start, a share of it later, none without
        // a premium or a timeout.
        assert_eq!(compute_speed_bonus(1_000, 3_600, 3_600), 1_000);
        assert_eq!(compute_speed_bonus(1_000, 900, 3_600), 250);
        assert_eq!(compute_speed_bonus(0, 900, 3_600), 0);
        assert_eq!(compute_speed_bonus(1_000, 900, 0), 0);
        assert_eq!(compute_speed_bonus(u128::MAX, 3_600, 3_600), u128::MAX);

        // Sums past u128 saturate instead of wrapping to a small reward.
        let (net, fee, bonus) = estimate_prover_reward(u128::MAX, u128::MAX, u128::MAX, 10, 10, 0);
        assert_eq!((net, fee, bonus), (u128::MAX, 0, u128::MAX));
        // A fee rate over 100% of a huge price does not fit either: the fee saturates, and the
        // payout is what is left of the (saturated) gross.
        let (net, fee, _) = estimate_prover_reward(u128::MAX, 0, 0, 0, 10, u16::MAX);
        assert_eq!((net, fee), (0, u128::MAX));
        // An ordinary job: 5% of the price, and the bonus on top.
        let (net, fee, bonus) = estimate_prover_reward(1_000_000, 500, 1_000, 900, 3_600, 500);
        assert_eq!(
            (net, fee, bonus),
            (1_000_000 + 500 + 250 - 50_000, 50_000, 250)
        );

        // A minimum above the maximum (a config the contract refuses) is a range of nothing.
        for curve in [CurveType::Linear, CurveType::Quadratic] {
            assert_eq!(compute_price(10, 5, 3_600, curve, 100), 10);
            assert_eq!(compute_price(u128::MAX, 0, u64::MAX, curve, 1), u128::MAX);
        }
        // The widest honest range does not overflow on the way.
        assert_eq!(
            compute_price(0, u128::MAX, u64::MAX, CurveType::Linear, u64::MAX - 1),
            u128::MAX - (u128::MAX / u64::MAX as u128)
        );
    }

    #[test]
    fn test_compute_price_linear() {
        // min=1e18, max=10e18, period=3600s
        let min = 1_000_000_000_000_000_000u128;
        let max = 10_000_000_000_000_000_000u128;
        let period = 3600u64;

        // At 0s: min
        assert_eq!(compute_price(min, max, period, CurveType::Linear, 0), min);
        // At 3600s: max
        assert_eq!(
            compute_price(min, max, period, CurveType::Linear, 3600),
            max
        );
        // At 1800s: midpoint
        let mid = compute_price(min, max, period, CurveType::Linear, 1800);
        assert_eq!(mid, 5_500_000_000_000_000_000u128);
    }

    #[test]
    fn test_compute_price_quadratic() {
        let min = 1_000_000_000_000_000_000u128;
        let max = 10_000_000_000_000_000_000u128;
        let period = 3600u64;

        // At 1800s (half): min + range * 0.25 = 1 + 9*0.25 = 3.25e18
        let price = compute_price(min, max, period, CurveType::Quadratic, 1800);
        assert_eq!(price, 3_250_000_000_000_000_000u128);
    }

    #[test]
    fn test_compute_price_fixed() {
        let price = 5_000_000_000_000_000_000u128;
        assert_eq!(
            compute_price(price, price, 3600, CurveType::Linear, 100),
            price
        );
    }

    #[test]
    fn test_ceil_div() {
        assert_eq!(ceil_div(0, 10), 0);
        assert_eq!(ceil_div(10, 3), 4);
        assert_eq!(ceil_div(9, 3), 3);
        assert_eq!(ceil_div(1, 1), 1);
    }

    #[test]
    fn test_compute_collateral_basic_and_floor() {
        // bps=10000 (100%) → raw == settled_price.
        assert_eq!(compute_collateral(1_000, 10_000, 0), 1_000);
        // Ceiling division: 100 * 15000 / 10000 = 150.
        assert_eq!(compute_collateral(100, 15_000, 0), 150);
        // Floor applies when raw < min_collateral_amount.
        assert_eq!(compute_collateral(100, 10_000, 500), 500);
        // Zero price → zero (no floor) .
        assert_eq!(compute_collateral(0, 15_000, 0), 0);
    }

    #[test]
    fn test_compute_collateral_uint96_overflow_guard() {
        const U96_MAX: u128 = (1u128 << 96) - 1;
        // Exactly u96max (bps=10000) is representable on-chain → returned as-is, NOT MAX.
        assert_eq!(compute_collateral(U96_MAX, 10_000, 0), U96_MAX);
        // Just over the ceiling → contract would revert CollateralOverflow, so we return
        // an unaffordable u128::MAX to make the evaluator skip the guaranteed-revert claim.
        assert_eq!(compute_collateral(U96_MAX, 10_001, 0), u128::MAX);
    }

    #[test]
    fn test_compute_collateral_floor_before_overflow() {
        const U96_MAX: u128 = (1u128 << 96) - 1;
        // A min-collateral floor that itself exceeds the u96 ceiling: the contract maxes
        // the floor in THEN require()s <= u96max, so it reverts. We must mirror that and
        // return u128::MAX (unaffordable), not the finite floor value — the floor must be
        // applied before the overflow check.
        assert_eq!(compute_collateral(1, 1, U96_MAX + 1), u128::MAX);
    }

    #[test]
    fn test_slash_split() {
        let collateral = 10_000_000_000_000_000_000u128; // 10e18
        let (keeper, burn, bonus) = compute_slash_split(collateral);

        // Keeper: max(0.5e18, 10e18 * 200/10000) = max(0.5e18, 0.2e18) = 0.5e18
        assert_eq!(keeper, 500_000_000_000_000_000u128);
        // Remaining: 9.5e18
        // Burn: 9.5e18 * 6500 / (6500 + 3300) = 9.5e18 * 6500/9800
        let remaining = collateral - keeper;
        let expected_burn = remaining * 6500 / 9800;
        assert_eq!(burn, expected_burn);
        assert_eq!(bonus, remaining - expected_burn);
        assert_eq!(keeper + burn + bonus, collateral);
    }

    #[test]
    fn proof_system_ids_match_the_deployed_constants() {
        // Handoff §3 / Constants.sol values on 743111.
        let hex = |p: ProofSystem| format!("{:x}", p.id());
        assert_eq!(
            hex(ProofSystem::Risc0Groth16),
            "f8fe527fde36a1f428dcd6b89b775a345a829f12ff8f54ba488149a8dc3960c5"
        );
        assert_eq!(
            hex(ProofSystem::Sp1Groth16),
            "023973b8ade217f37321f4b8d736956d5d075aee2500f6edd67d63f4ef51429d"
        );
        assert_eq!(
            hex(ProofSystem::Sp1Plonk),
            "1ea5c35f3bde6fda536b672488334cd2e98e3ff554f1835725ba35ce0cf3579f"
        );
        assert_eq!(
            hex(ProofSystem::OpenVmHalo2),
            "c2f840cd747be40c46b043261812b681bb030ae49b44faf1249979380dca5155"
        );
        // keccak256 of the labels (computed independently with pycryptodome's Keccak-256).
        assert_eq!(
            hex(ProofSystem::Risc0KeccakStark),
            "b86eea59ff3b145c096acf2587334e3cff5cdc60a5be787e4d0a1397ef78d4f0"
        );
        assert_eq!(
            hex(ProofSystem::Risc0Hybrid),
            "44a47926a890c98b37fb1e79a96a509fe4939f5843c345216580526355594782"
        );
        for p in [ProofSystem::Risc0KeccakStark, ProofSystem::Risc0Hybrid] {
            assert_eq!(p.backend(), "risc0");
            assert!(p.needs_keccak_stark());
        }
        assert!(ProofSystem::Risc0Hybrid.carries_risc0_groth16());
        assert!(!ProofSystem::Risc0KeccakStark.carries_risc0_groth16());
        assert!(!ProofSystem::Risc0Groth16.needs_keccak_stark());
        for p in ProofSystem::ALL {
            assert_eq!(ProofSystem::from_id(p.id()), Some(p));
        }
        // Retired ids are refused at submit on v2: they must never resolve.
        for retired in ["risczero.v1", "sp1.v1", "openvm.v1"] {
            assert_eq!(
                ProofSystem::from_id(alloy::primitives::keccak256(retired)),
                None
            );
        }
        assert_eq!(ProofSystem::from_id(custom_verifier_id()), None);
        assert!(is_sp1_id(sp1_groth16_v1_id()) && is_sp1_id(sp1_plonk_v1_id()));
        assert!(!is_sp1_id(risc_zero_groth16_v1_id()));
    }
}
