//! What the key's ETH has to cover: one figure, used by the miner's claim gate, `doctor`, `status`,
//! `stake` and the setup wizard, so they never disagree on how much is enough.
//!
//! A claim is sent with a fixed gas limit, and its fulfil with `fulfill_gas_limit` (10M by default).
//! The node admits a transaction only while the balance covers `gas limit x maxFeePerGas`, so a key
//! must hold that much for every fulfil it may still have to send, whatever the fulfil really spends
//! (about 1M gas: the claim and a Groth16 fulfil, `hemiprove-abi/INTERACTION_GUIDE.md`).

/// The gas limit every claim is sent with (`claimJob`, also the claim leg of a batch).
pub const CLAIM_GAS_LIMIT: u64 = crate::jobs::CLAIM_JOB_GAS_LIMIT;

/// What approving, staking and (when the stake fails after the approve) revoking the allowance can
/// take together: three ERC-20 / Staking calls, each well under 100k gas.
pub const STAKE_FLOW_GAS: u64 = 300_000;

const ONE_ETH: u128 = 1_000_000_000_000_000_000;

/// The fee to size a need at: `max_fee`, never below the minimum tip every send carries.
fn fee(max_fee: u128) -> u128 {
    max_fee.max(crate::client::MIN_PRIORITY_FEE_WEI)
}

/// Wei the balance must cover for the node to admit one more claim and its fulfil, with `held`
/// fulfils of locks already held (each one may still have to be sent): `fulfill_gas_limit x maxFee`
/// per fulfil, plus the claim's gas limit. The claim gate holds new claims below it.
pub fn claim_need(fulfill_gas_limit: u64, max_fee: u128, held: usize) -> u128 {
    let max_fee = fee(max_fee);
    (fulfill_gas_limit as u128)
        .saturating_mul(max_fee)
        .saturating_mul(held as u128 + 1)
        .saturating_add((CLAIM_GAS_LIMIT as u128).saturating_mul(max_fee))
}

/// Wei the fulfils of `held` locks alone need at `max_fee`: below it, a lock already held may not
/// get its fulfil sent (and is released at the penalty, or slashed).
pub fn held_need(fulfill_gas_limit: u64, max_fee: u128, held: usize) -> u128 {
    (fulfill_gas_limit as u128)
        .saturating_mul(fee(max_fee))
        .saturating_mul(held as u128)
}

/// What to keep per lock held at once, at the fee ceiling the fulfil ladder may climb to: one claim
/// and its fulfil at `fee_ceiling` (about 0.04 ETH at the 10M default and 4 gwei).
pub fn reserve_per_lock(fulfill_gas_limit: u64, fee_ceiling: u128) -> u128 {
    claim_need(fulfill_gas_limit, fee_ceiling, 0)
}

/// Wei approving and staking need at `max_fee` (see [`STAKE_FLOW_GAS`]).
pub fn stake_flow_need(max_fee: u128) -> u128 {
    (STAKE_FLOW_GAS as u128).saturating_mul(fee(max_fee))
}

/// A wei amount as ETH with its unit, e.g. "0.0400 ETH" (gas balances are fractions of an ETH, so
/// whole-ETH or raw-wei text tells the operator nothing): 4 decimals, 6 below 0.01 ETH so a small
/// balance and a small need do not print the same. `up` rounds up (for an amount needed).
pub fn fmt_eth(wei: u128, up: bool) -> String {
    let places: u32 = if wei < ONE_ETH / 100 { 6 } else { 4 };
    let unit = ONE_ETH / 10u128.pow(places);
    let units = wei / unit + u128::from(up && !wei.is_multiple_of(unit));
    let scale = 10u128.pow(places);
    format!(
        "{}.{:0width$} ETH",
        units / scale,
        units % scale,
        width = places as usize
    )
}

/// A wei amount as ETH rounded UP to 0.01 ETH, for advice ("keep ~0.05 ETH per held lock").
pub fn fmt_eth_cents_up(wei: u128) -> String {
    let unit = ONE_ETH / 100;
    let cents = wei / unit + u128::from(!wei.is_multiple_of(unit));
    format!("{}.{:02} ETH", cents / 100, cents % 100)
}

/// The gas this key's own transactions spent in this process: `gasUsed x effectiveGasPrice` of
/// each receipt the send paths saw, counted once per transaction hash. A transaction whose receipt
/// was never seen here (a fulfil that mined after its sender gave up waiting, a send of another
/// process) is not in it, nor is the L1 data fee an OP-stack receipt carries beside it: a figure
/// for the session's net, not an account statement.
#[derive(Debug, Default)]
pub struct SpendBook {
    total: u128,
    /// The hashes counted, oldest first (bounded: a receipt is only seen again within minutes).
    seen: std::collections::VecDeque<alloy::primitives::B256>,
}

impl SpendBook {
    const SEEN_CAP: usize = 4096;

    /// Count `gas_used x effective_gas_price` for `tx_hash`, unless it was counted already.
    pub fn note(
        &mut self,
        tx_hash: alloy::primitives::B256,
        gas_used: u64,
        effective_gas_price: u128,
    ) {
        if self.seen.contains(&tx_hash) {
            return;
        }
        if self.seen.len() >= Self::SEEN_CAP {
            self.seen.pop_front();
        }
        self.seen.push_back(tx_hash);
        self.total = self
            .total
            .saturating_add(u128::from(gas_used).saturating_mul(effective_gas_price));
    }

    /// Wei spent so far.
    pub fn total(&self) -> u128 {
        self.total
    }
}

impl crate::client::ChainClient {
    /// Wei of gas this key's own transactions spent in this process, as far as their receipts were
    /// seen ([`SpendBook`]).
    pub fn gas_spent(&self) -> u128 {
        self.spend_book().total()
    }

    /// [`claim_need`] for this key at today's fees (one fee quote).
    pub async fn claim_gas_need(&self, held: usize) -> u128 {
        let (_, max_fee) = self.base_fees().await;
        claim_need(self.fulfill_gas_limit, max_fee, held)
    }

    /// A warning when this key's ETH would not let the miner claim at all (below one claim and its
    /// fulfil at today's fees), naming the address to fund; `None` when it would, or when the
    /// balance could not be read.
    pub async fn eth_short_of_a_claim(&self) -> Option<String> {
        let need = self.claim_gas_need(0).await;
        let have: u128 = self
            .get_eth_balance()
            .await
            .ok()?
            .try_into()
            .unwrap_or(u128::MAX);
        (have < need).then(|| {
            format!(
                "{} holds {}, under the {} that one claim and its fulfil need for gas at today's \
                 fees: the miner claims nothing until it has that. Send ETH to {} (keep about {} \
                 per job held at once).",
                self.address,
                fmt_eth(have, false),
                fmt_eth(need, true),
                self.address,
                fmt_eth_cents_up(reserve_per_lock(self.fulfill_gas_limit, self.fee_ceiling)),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    /// The session's gas is each receipt's `gasUsed x effectiveGasPrice`, counted once per hash.
    #[test]
    fn the_spend_book_counts_each_receipt_once() {
        use alloy::primitives::B256;
        let mut book = SpendBook::default();
        book.note(B256::repeat_byte(1), 1_000_000, 240_000_000);
        book.note(B256::repeat_byte(1), 1_000_000, 240_000_000);
        book.note(B256::repeat_byte(2), 21_000, 1_000_000_000);
        assert_eq!(book.total(), 240_000_000_000_000 + 21_000_000_000_000);
    }

    use super::*;

    const GWEI: u128 = 1_000_000_000;

    /// The claim gate's formula: every held fulfil, this claim's fulfil, and the claim itself.
    #[test]
    fn the_claim_need_counts_every_held_fulfil_and_the_claim() {
        let fee = 2 * GWEI;
        assert_eq!(claim_need(10_000_000, fee, 0), (10_000_000 + 300_000) * fee);
        assert_eq!(
            claim_need(10_000_000, fee, 2),
            3 * 10_000_000 * fee + 300_000 * fee
        );
        // Held locks alone: no claim, no new fulfil.
        assert_eq!(held_need(10_000_000, fee, 2), 2 * 10_000_000 * fee);
        assert_eq!(held_need(10_000_000, fee, 0), 0);
        // A zero quote (none read yet) still sizes at the minimum tip, never at nothing.
        assert!(claim_need(10_000_000, 0, 0) > 0);
    }

    /// At the default fulfil limit and fee ceiling a held lock wants about 0.04 ETH: "~0.05" as
    /// advice, rounded up to the cent.
    #[test]
    fn a_held_lock_wants_about_five_hundredths_of_an_eth_at_the_ceiling() {
        let per_lock = reserve_per_lock(10_000_000, 4 * GWEI);
        assert_eq!(per_lock, 41_200_000 * GWEI);
        assert_eq!(fmt_eth_cents_up(per_lock), "0.05 ETH");
        assert_eq!(fmt_eth_cents_up(0), "0.00 ETH");
        assert_eq!(fmt_eth_cents_up(ONE_ETH / 100), "0.01 ETH");
        assert_eq!(stake_flow_need(GWEI), 300_000 * GWEI);
    }

    #[test]
    fn eth_amounts_render_with_their_unit() {
        assert_eq!(fmt_eth(40_000_000_000_000_000, false), "0.0400 ETH");
        assert_eq!(fmt_eth(1_234_500_000_000_000_000, false), "1.2345 ETH");
        assert_eq!(fmt_eth(0, false), "0.000000 ETH");
        assert_eq!(fmt_eth(180_000_000_000_001, true), "0.000181 ETH");
        assert_eq!(fmt_eth(180_000_000_000_001, false), "0.000180 ETH");
    }
}
