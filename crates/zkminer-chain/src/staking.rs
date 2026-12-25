use alloy::primitives::{Address, U256};
use anyhow::{Context, Result};

use crate::exit::{explain_staking_revert, StakingOp};
use crate::revert::revert_data_of;
use crate::tx::TX_RECEIPT_TIMEOUT;
use zkminer_contracts::bindings::{IHemiProveStaking, IERC20};

use crate::client::ChainClient;

/// Hemi testnet chain ID — gate testnet-only operations like public mint().
pub const TESTNET_CHAIN_ID: u64 = 743111;

/// Staking information for a prover.
#[derive(Debug, Clone)]
pub struct StakeInfo {
    pub total_staked: u128,
    pub locked_collateral: u128,
    pub available_collateral: u128,
    pub unstake_amount: u128,
    pub unstake_request_time: u64,
    /// Block number the current stake was deposited at (a block number, not a
    /// unix timestamp). Claim eligibility is `block.number > deposit_block`;
    /// there is no wall-clock staking-age gate.
    pub deposit_block: u64,
    /// The block these figures were read at, when known (the refresh multicall reads its head in
    /// the same call). `available_collateral` already nets out every lock mined by this block, which
    /// is how the claim gate tells a reservation already counted on-chain from one that is not yet.
    pub read_block: Option<u64>,
}

/// Prover performance statistics.
#[derive(Debug, Clone)]
pub struct ProverStatistics {
    pub jobs_fulfilled: u64,
    pub jobs_slashed: u64,
    pub jobs_released: u64,
    pub total_earned: u128,
    pub first_fulfillment_at: u64,
    pub last_fulfillment_at: u64,
}

impl ChainClient {
    /// Get staking info for a prover.
    pub async fn get_stake_info(&self, prover: Address) -> Result<StakeInfo> {
        let staking = IHemiProveStaking::new(self.hemi_prove_staking, &*self.provider);

        let stake = staking
            .getProverStake(prover)
            .call()
            .await
            .context("Failed to get prover stake")?;
        let available = staking
            .getAvailableCollateral(prover)
            .call()
            .await
            .context("Failed to get available collateral")?;

        Ok(StakeInfo {
            total_staked: stake.totalStaked,
            locked_collateral: stake.lockedCollateral,
            available_collateral: available,
            unstake_amount: stake.unstakeAmount,
            unstake_request_time: stake.unstakeRequestTime.to::<u64>(),
            deposit_block: stake.depositBlock.to::<u64>(),
            // Two separate reads, at whatever blocks the node served them: unknown.
            read_block: None,
        })
    }

    /// Get prover statistics.
    pub async fn get_prover_stats(&self, prover: Address) -> Result<ProverStatistics> {
        let staking = IHemiProveStaking::new(self.hemi_prove_staking, &*self.provider);

        let stats = staking
            .getProverStats(prover)
            .call()
            .await
            .context("Failed to get prover stats")?;

        Ok(ProverStatistics {
            jobs_fulfilled: stats.jobsFulfilled,
            jobs_slashed: stats.jobsSlashed,
            jobs_released: stats.jobsReleased,
            total_earned: stats.totalEarned.to::<u128>(),
            first_fulfillment_at: stats.firstFulfillmentAt.to::<u64>(),
            last_fulfillment_at: stats.lastFulfillmentAt.to::<u64>(),
        })
    }

    /// Get HEMI token balance.
    pub async fn get_hemi_balance(&self, account: Address) -> Result<U256> {
        let token = IERC20::new(self.hemi_token, &*self.provider);
        let balance = token
            .balanceOf(account)
            .call()
            .await
            .context("Failed to get HEMI balance")?;
        Ok(balance)
    }

    /// Get HEMI token allowance for the staking contract.
    pub async fn get_hemi_allowance(&self, owner: Address, spender: Address) -> Result<U256> {
        let token = IERC20::new(self.hemi_token, &*self.provider);
        let allowance = token
            .allowance(owner, spender)
            .call()
            .await
            .context("Failed to get HEMI allowance")?;
        Ok(allowance)
    }

    /// Approve HEMI token spending for the staking contract. The block the approve was mined in,
    /// when its receipt says.
    pub async fn approve_hemi_token(&self, spender: Address, amount: U256) -> Result<Option<u64>> {
        // Route through the nonce allocator with an EXPLICIT nonce so this shares one
        // nonce sequence with the job txs. Without this, staking goes through alloy's
        // independent NonceFiller and can occupy a nonce the allocator hands to a concurrent
        // lifecycle task (a re-stake during live proving), where the keep+escalate path would
        // then displace one tx with the other — the exact sibling-displacement the allocator
        // exists to prevent.
        let token = IERC20::new(self.hemi_token, &*self.provider);
        let nonce = self.reserve_nonce().await?;
        // Both fee fields, with the Hemi floors (a 1-wei tip is accepted but never mined).
        let (tip, max_fee) = self.base_fees().await;
        let tx = token
            .approve(spender, amount)
            .nonce(nonce)
            .max_priority_fee_per_gas(tip)
            .max_fee_per_gas(max_fee);
        let send_result = {
            let _guard = self.tx_lock.lock().await;
            self.sign_and_send(tx.into_transaction_request()).await
        };
        // An answer that may have come after the node took the approve (a timeout, a reset, "already
        // known") counts as sent: recycling its nonce would have the next reservation draw it and
        // replace our own live approve.
        let send_result = send_result.and_then(|s| {
            let s = s.unless_refused()?;
            if let Err(e) = &s.answer {
                tracing::warn!(
                    "the approve send did not answer cleanly ({e}); it may have reached the node, \
                     so it is treated as sent (tx {:?})",
                    s.hash
                );
            }
            Ok(s)
        });
        let pending = match send_result {
            Ok(s) => {
                // Retire any stale abort record: the node ACCEPTED this send, so the nonce
                // is legitimately in use. These paths share the job allocator but cannot
                // record an abort, so without this a nonce
                // recycled by a job give-up and then taken by a stake keeps its record, and
                // the ungated watchdog evicts the live stake with a >=4x self-transfer.
                self.note_nonce_in_use(nonce);
                // The fee pair is ours now (explicit), so record it: a later same-nonce
                // replacement (incl. the watchdog's heal) must lift over it.
                self.note_broadcast_fee(nonce, tip, max_fee, max_fee);
                self.note_signed_send(nonce, &s);
                s.hash
            }
            Err(e) => {
                self.abort_nonce(nonce);
                // An errored send may still have reached the node; if the tx later mines,
                // the aborted nonce sits in `freed` and would be re-issued -> permanent
                // "nonce too low" collision (the setup wizard has no concurrent job task to
                // trigger the self-heal). resync prunes freed below the mined frontier;
                // harmless no-op otherwise, and it follows the same abort→resync pattern as
                // the job path. The match sits outside the tx_lock so the resync read never
                // holds up concurrent senders.
                self.resync_nonce().await.ok();
                // A node that ran the call first (gas estimation) and saw it revert says why:
                // nothing was broadcast.
                if let Some(data) = revert_data_of(&e) {
                    return Err(anyhow::Error::new(StakingRefused {
                        what: "approve",
                        reason: explain_staking_revert(StakingOp::Approve, &data),
                    }));
                }
                return Err(e).context("Failed to send approve tx");
            }
        };
        let tx_hash = pending;
        tracing::info!("approve tx sent: {:?}, waiting for receipt...", tx_hash);
        // Poll for the receipt (no heartbeat watcher). None (no receipt within budget,
        // incl. transient RPC/429) → resync + bail, WITHOUT recycling the nonce. The node
        // accepted this send, so the tx may still be resident (see the timeout branch below).
        let receipt = match self.await_own_receipt(tx_hash, TX_RECEIPT_TIMEOUT).await {
            Some(r) => r,
            None => {
                // Do NOT abort here. The node ACCEPTED this send — only the RECEIPT
                // was not observed — so the tx may well still be resident. `abort` inserts
                // into `freed` AND writes an abort record, and the `resync` below cannot undo
                // either: the stake is unmined, so the mined frontier IS this nonce and
                // `freed.retain(f >= chain_nonce)` keeps it. That is the gap detector's
                // branch (B) trigger, and the watchdog consumes branch (B) ungated — ~45-105s
                // later it bids max(4x base, 2 gwei) with no floor to lift over (staking
                // records no fee) and replaces the live stake with a 0-value self-transfer.
                // Nothing retries: the caller's StakeUnobserved arm deliberately neither
                // re-sends nor revokes, precisely because "the stake tx may still be in the
                // mempool".
                //
                // Leaving the nonce reserved-but-unresolved is safe: if the tx really was
                // dropped, the gap detector's branch (A) finds the hole off the node's pending
                // count as soon as anything is reserved above it, and a restart re-anchors at
                // that same pending count. Do NOT substitute `note_unresolved` — it writes the
                // abort record, which is the other half of branch (B)'s disjunction.
                // The broadcast tx may mine AFTER the budget; without a resync the aborted
                // nonce would be re-issued from `freed` → permanent "nonce too low" collision
                // with no job task around to self-heal.
                self.resync_nonce().await.ok();
                anyhow::bail!("approve receipt not confirmed (tx {tx_hash:?})");
            }
        };
        // Mined (success or revert) consumed the nonce.
        self.commit_nonce(nonce);
        if !receipt.status() {
            // A receipt carries no revert data: run the same call again to learn why.
            let why = match token
                .approve(spender, amount)
                .from(self.address)
                .call()
                .await
            {
                Ok(_) => MINED_REVERT_GONE.to_string(),
                Err(e) => revert_data_of(&e).map_or_else(
                    || format!("the call could not be re-run to say why: {e}"),
                    |data| explain_staking_revert(StakingOp::Approve, &data),
                ),
            };
            anyhow::bail!(
                "the approve transaction {tx_hash:?} was mined but reverted (its gas is spent): \
                 {why}"
            );
        }
        tracing::info!(
            "HEMI token approval confirmed: {:?}",
            receipt.transaction_hash
        );
        Ok(receipt.block_number)
    }

    /// Stake HEMI tokens for a prover. The stake transaction's hash once it is confirmed. Its gas
    /// estimate is pinned to `approved_at` (the block an approve made just before was mined in) when
    /// given: a load-balanced RPC's replica that has not reached that block would refuse the stake
    /// for an allowance it does not see yet.
    ///
    /// Private: only [`Self::approve_and_stake`] sends a stake, after its pre-flights (among them
    /// that no transaction an earlier run sent is still unmined, `foreign_pending`). A public stake
    /// beside it skipped them.
    async fn stake_after(
        &self,
        amount: u128,
        approved_at: Option<u64>,
    ) -> Result<alloy::primitives::TxHash> {
        use alloy::eips::eip2718::Encodable2718 as _;
        use alloy::network::TransactionBuilder as _;
        use alloy::providers::Provider as _;
        if self.is_watch_only() {
            anyhow::bail!("a watch-only client signs nothing; the stake was not sent");
        }
        let staking = IHemiProveStaking::new(self.hemi_prove_staking, &*self.provider);
        let nonce = self.reserve_nonce().await?; // explicit nonce via the shared allocator
                                                 // Both fee fields, with the Hemi floors (a 1-wei tip is accepted but never mined).
        let (tip, max_fee) = self.base_fees().await;
        let mut request = staking
            .stake(self.address, amount)
            .from(self.address)
            .nonce(nonce)
            .max_priority_fee_per_gas(tip)
            .max_fee_per_gas(max_fee)
            .into_transaction_request();
        // Nothing is broadcast before the signed envelope exists, so a failure up to then
        // (the gas estimate, signing) is a definite "not sent": abort→resync, see
        // approve_hemi_token for rationale.
        let refused_before_send = |e: alloy::transports::TransportError| {
            let data = e.as_error_resp().and_then(|p| p.as_revert_data());
            match data {
                Some(data) => anyhow::Error::new(StakingRefused {
                    what: "stake",
                    reason: explain_staking_revert(StakingOp::Stake, &data),
                }),
                None => anyhow::Error::new(e).context("Failed to send stake tx"),
            }
        };
        if let Some(block) = approved_at {
            match self.pinned_stake_gas(&request, block).await {
                Ok(Some(gas)) => request.set_gas_limit(gas),
                // The pinned estimate could not run (the replica is still behind the approve's
                // block): not estimated at the head, where that replica would refuse the stake for
                // the allowance it does not see yet, and the approve would be revoked. A fixed
                // limit instead; what the stake does not use is not charged.
                Ok(None) => {
                    tracing::warn!(
                        "the stake's gas could not be estimated as of the approve's block {block}; \
                         sending it with a fixed limit of {FALLBACK_STAKE_GAS} gas"
                    );
                    request.set_gas_limit(FALLBACK_STAKE_GAS);
                }
                Err(e) => {
                    self.abort_nonce(nonce);
                    self.resync_nonce().await.ok();
                    return Err(refused_before_send(e));
                }
            }
        }
        // `Ok`: sent. `Err(Ok)`: broadcast, with an error that may have come after the node took
        // it. `Err(Err)`: not sent.
        let sent = {
            let _guard = self.tx_lock.lock().await;
            match self.provider.fill(request).await {
                Err(e) => Err(Err(refused_before_send(e))),
                Ok(filled) => match filled.try_into_envelope() {
                    Err(e) => Err(Err(anyhow::anyhow!(
                        "Failed to send stake tx: it could not be signed ({e})"
                    ))),
                    Ok(envelope) => {
                        // The hash is the signed envelope's: known whatever the send answers.
                        let tx_hash = *envelope.tx_hash();
                        let raw = alloy::primitives::Bytes::from(envelope.encoded_2718());
                        match self.provider.send_raw_transaction(&raw).await {
                            Ok(_) => Ok((tx_hash, raw)),
                            Err(e) if send_error_is_refusal(&e) => Err(Err(anyhow::Error::new(e)
                                .context(format!(
                                    "Failed to send stake tx: the node refused it (tx \
                                     {tx_hash:?}, not sent)"
                                )))),
                            Err(e) => Err(Ok((tx_hash, raw, e))),
                        }
                    }
                },
            }
        };
        let (tx_hash, raw) = match sent {
            Ok(sent) => sent,
            // The signed stake may have reached the node (a timeout or a reset after it took the
            // raw transaction, an answer that it already holds it): treat it as sent. Aborting
            // the nonce or reporting nothing staked could revoke or re-stake over a live stake.
            Err(Ok((tx_hash, raw, e))) => {
                tracing::warn!(
                    "the stake send did not answer cleanly ({e}); it may have reached the node, \
                     so it is treated as sent (tx {tx_hash:?})"
                );
                (tx_hash, raw)
            }
            Err(Err(e)) => {
                self.abort_nonce(nonce);
                self.resync_nonce().await.ok();
                return Err(e);
            }
        };
        // Retire any stale abort record: the node may hold this send, so the nonce is
        // legitimately in use. These paths share the job allocator but cannot record an abort,
        // so without this a nonce recycled by a job give-up and then taken by a stake keeps its
        // record, and the ungated watchdog evicts the live stake with a >=4x self-transfer.
        self.note_nonce_in_use(nonce);
        // The fee pair is ours now (explicit), so record it: a later same-nonce replacement
        // (incl. the watchdog's heal) must lift over it.
        self.note_broadcast_fee(nonce, tip, max_fee, max_fee);
        // Its signed bytes: what the gap watchdog sends again, never replaces, should a replica's
        // pending count not show the stake.
        self.note_signed_raw(nonce, tx_hash, raw);
        tracing::info!("stake tx sent: {:?}, waiting for receipt...", tx_hash);
        // Poll for the receipt (no heartbeat watcher); None → resync + bail, and
        // deliberately NO abort — see the timeout branch below.
        let receipt = match self.await_own_receipt(tx_hash, TX_RECEIPT_TIMEOUT).await {
            Some(r) => r,
            None => {
                // Do NOT abort here. The node ACCEPTED this send — only the RECEIPT
                // was not observed — so the tx may well still be resident. `abort` inserts
                // into `freed` AND writes an abort record, and the `resync` below cannot undo
                // either: the stake is unmined, so the mined frontier IS this nonce and
                // `freed.retain(f >= chain_nonce)` keeps it. That is the gap detector's
                // branch (B) trigger, and the watchdog consumes branch (B) ungated — ~45-105s
                // later it bids max(4x base, 2 gwei) with no floor to lift over (staking
                // records no fee) and replaces the live stake with a 0-value self-transfer.
                // Nothing retries: the caller's StakeUnobserved arm deliberately neither
                // re-sends nor revokes, precisely because "the stake tx may still be in the
                // mempool".
                //
                // Leaving the nonce reserved-but-unresolved is safe: if the tx really was
                // dropped, the gap detector's branch (A) finds the hole off the node's pending
                // count as soon as anything is reserved above it, and a restart re-anchors at
                // that same pending count. Do NOT substitute `note_unresolved` — it writes the
                // abort record, which is the other half of branch (B)'s disjunction.
                self.resync_nonce().await.ok(); // late-mine self-heal
                                                // Typed, not a string: the caller MUST be able to tell "not observed" from
                                                // "definitely failed". await_receipt returns None after absorbing RPC errors
                                                // and 429s (see tx.rs), so the dominant cause is a tx STILL PENDING, not one
                                                // that failed. Everything the caller would do to clean up — revoke, retry —
                                                // is destructive against a live tx.
                return Err(anyhow::Error::new(StakeUnobserved { tx_hash, nonce }));
            }
        };
        self.commit_nonce(nonce);
        if !receipt.status() {
            let why = match staking
                .stake(self.address, amount)
                .from(self.address)
                .call()
                .await
            {
                Ok(_) => MINED_REVERT_GONE.to_string(),
                Err(e) => revert_data_of(&e).map_or_else(
                    || format!("the call could not be re-run to say why: {e}"),
                    |data| explain_staking_revert(StakingOp::Stake, &data),
                ),
            };
            anyhow::bail!(
                "the stake transaction {tx_hash:?} was mined but reverted (its gas is spent, no \
                 HEMI moved): {why}"
            );
        }
        tracing::info!(
            "Staked {} HEMI: {:?}",
            fmt_hemi_ceil(amount),
            receipt.transaction_hash
        );
        Ok(receipt.transaction_hash)
    }

    /// The stake's gas estimate as of block `block` (not the head: a replica behind `block` fails
    /// the read rather than answering from before it), tried a few times. `Ok(None)`: it could
    /// not run; `Err`: the node ran it and it reverted (the error carries the revert data).
    async fn pinned_stake_gas(
        &self,
        request: &alloy::rpc::types::TransactionRequest,
        block: u64,
    ) -> std::result::Result<Option<u64>, alloy::transports::TransportError> {
        use alloy::providers::Provider as _;
        for attempt in 0..PINNED_ESTIMATE_TRIES {
            if attempt > 0 {
                tokio::time::sleep(PINNED_ESTIMATE_WAIT).await;
            }
            match self
                .provider
                .estimate_gas(request.clone())
                .block(alloy::eips::BlockId::number(block))
                .await
            {
                Ok(gas) => return Ok(Some(gas)),
                Err(e) if e.as_error_resp().and_then(|p| p.as_revert_data()).is_some() => {
                    return Err(e)
                }
                Err(e) => tracing::debug!("stake gas estimate at block {block} failed: {e}"),
            }
        }
        Ok(None)
    }

    /// Whether Staking would accept `stake(self, amount)` from this account now (as of block `at`
    /// when given, the block an approve made just before was mined in: a replica behind it fails
    /// the call instead of refusing for an allowance it does not see yet): `eth_call` from our own
    /// address (a call without one comes from the zero address, which `stake` refuses
    /// `Unauthorized` whatever the amount). `Err(StakingRefused)` says why not; nothing is sent.
    /// A call that fails without revert data (the RPC) is not a refusal: `Ok`, and the send's own
    /// gas estimate checks again.
    pub async fn precheck_stake(&self, amount: u128, at: Option<u64>) -> Result<()> {
        let staking = IHemiProveStaking::new(self.hemi_prove_staking, &*self.provider);
        let call = staking.stake(self.address, amount).from(self.address);
        let call = match at {
            Some(block) => call.block(alloy::eips::BlockId::number(block)),
            None => call,
        };
        match call.call().await {
            Ok(_) => Ok(()),
            Err(e) => match revert_data_of(&e) {
                Some(data) => Err(anyhow::Error::new(StakingRefused {
                    what: "stake",
                    reason: explain_staking_revert(StakingOp::Stake, &data),
                })),
                None => {
                    tracing::warn!("stake pre-check could not run ({e}); sending the stake anyway");
                    Ok(())
                }
            },
        }
    }

    /// Revoke a previously granted allowance by setting it to zero.
    ///
    /// Use this to clean up a dangling approval from a failed approve+stake flow.
    pub async fn revoke_approval(&self, spender: Address) -> Result<()> {
        self.approve_hemi_token(spender, U256::ZERO)
            .await
            .map(|_| ())
    }

    /// Convenience: approve + stake in a single call.
    ///
    /// Validates the HEMI balance first (approve on its own does not require
    /// balance, but stake reverts in transferFrom — this avoids a dangling
    /// allowance from a guaranteed-to-fail stake). If stake fails after approve
    /// succeeded, attempts to revoke the residual allowance and reports both
    /// errors so the user isn't left with an invisible standing approval.
    ///
    /// The stake transaction's hash, or `None` when its receipt was not seen but the staked total
    /// shows it landed.
    pub async fn approve_and_stake(
        &self,
        amount: u128,
    ) -> Result<Option<alloy::primitives::TxHash>> {
        self.approve_and_stake_beside_locks(amount, 0).await
    }

    /// [`Self::approve_and_stake`] from inside a running miner that holds `held_locks` locks: the
    /// ETH pre-flight also keeps what their fulfils need ([`crate::gas::held_need`]), so the
    /// approve and the stake cannot spend the gas a held lock's fulfil needs.
    pub async fn approve_and_stake_beside_locks(
        &self,
        amount: u128,
        held_locks: usize,
    ) -> Result<Option<alloy::primitives::TxHash>> {
        let amount_u256 = U256::from(amount);

        // Snapshot the staked total so a failed-looking stake can be checked against
        // on-chain truth below. See the Err arm for why this matters.
        let staked_before = self
            .get_stake_info(self.address)
            .await
            .ok()
            .map(|s| s.total_staked);

        // Pre-flight: must have enough HEMI for the stake itself to succeed.
        let balance = self
            .get_hemi_balance(self.address)
            .await
            .context("Failed to read HEMI balance before staking")?;
        if balance < amount_u256 {
            anyhow::bail!(
                "Insufficient HEMI balance: have {} HEMI, need {} HEMI (no approval sent)",
                fmt_hemi_floor(balance),
                fmt_hemi_ceil(amount),
            );
        }

        // Pre-flight: the ETH for the approve, the stake and a possible revoke (and, beside held
        // locks, their fulfils). Short, the approve would land and the stake be refused for gas,
        // leaving the allowance behind with no ETH to revoke it.
        let (_, max_fee) = self.base_fees().await;
        let eth: u128 = self
            .get_eth_balance()
            .await
            .context("Failed to read the ETH balance before staking")?
            .try_into()
            .unwrap_or(u128::MAX);
        stake_gas_check(
            self.address,
            eth,
            max_fee,
            self.fulfill_gas_limit,
            held_locks,
        )?;

        // Pre-flight: no transaction of this account that this process did not send is still
        // unmined. One may be a stake whose receipt wait a restart (or a closed console) cut off:
        // staking shut while a stake is pending lives in the miner's memory only, and a stake sent
        // now would take the next nonce and land beside it, the same HEMI staked twice. Shut until
        // it is mined or dropped; a fresh look each time.
        if let Some((from, to)) = self
            .foreign_pending()
            .await
            .context("Failed to check for transactions still pending before staking")?
        {
            anyhow::bail!(
                "{} transaction(s) of {} sent before this run (nonce {from}{}) are not mined yet: \
                 one may be a stake whose receipt was not seen, which may still land. Nothing was \
                 sent: check `zkminer status` (the staked total) and stake again once they are \
                 mined or dropped",
                to - from,
                self.address,
                if to - from > 1 {
                    format!(" to {}", to - 1)
                } else {
                    String::new()
                }
            );
        }

        let current_allowance = self
            .get_hemi_allowance(self.address, self.hemi_prove_staking)
            .await?;
        let (did_approve_here, approved_at) = if current_allowance < amount_u256 {
            tracing::info!(
                "Approving {} HEMI for the staking contract...",
                fmt_hemi_ceil(amount)
            );
            let block = self
                .approve_hemi_token(self.hemi_prove_staking, amount_u256)
                .await?;
            (true, block)
        } else {
            (false, None)
        };

        // Ask Staking first, now that the allowance is in place: a refusal is explained and costs
        // no stake transaction (the revoke below still cleans up an approve made here). Both the
        // pre-check and the stake's gas estimate read as of the approve's block, so a replica
        // that has not seen the approve cannot refuse the stake and have the approve revoked.
        let staked = match self.precheck_stake(amount, approved_at).await {
            Ok(()) => self.stake_after(amount, approved_at).await,
            Err(refused) => Err(refused),
        };
        match staked {
            Ok(hash) => Ok(Some(hash)),
            Err(stake_err) => {
                // `await_receipt` returns None for "not observed" — an RPC hiccup or a 429 —
                // NOT for "did not land"; tx.rs tells callers to poll on-chain STATE before
                // acting on it. Every job path does; this one did not. Reporting a stake that
                // landed as a failure is worse than a bare error: nothing stops the operator
                // re-running, and a second stake is locked behind a delayed unstake.
                if let Some(before) = staked_before {
                    if let Ok(after) = self.get_stake_info(self.address).await {
                        if after.total_staked >= before.saturating_add(amount) {
                            tracing::warn!(
                                "stake receipt was not observed, but on-chain staked total rose \
                                 {} -> {} — the stake DID land. Not retrying, not revoking.",
                                before,
                                after.total_staked,
                            );
                            return Ok(None);
                        }
                    }
                }
                // The stake tx may still be in the mempool. Revoking now would be actively
                // harmful, and not only because the allowance is still needed: the stake's
                // nonce N is left reserved-but-UNRESOLVED — deliberately not in `freed` — so
                // the revoke would reserve a FRESH nonce above N and queue behind it. It
                // cannot mine until the stake does, and if the stake was in fact dropped it
                // never mines at all, leaving a second unresolved nonce stacked on the first.
                // A dangling one-stake allowance is far cheaper than evicting the stake.
                if stake_err.downcast_ref::<StakeUnobserved>().is_some() {
                    if did_approve_here {
                        tracing::warn!(
                            "Leaving the {} HEMI allowance in place: the stake tx was not \
                             observed and may still be pending. Revoking now could evict it.",
                            amount,
                        );
                    }
                    return Err(stake_err);
                }
                if !did_approve_here {
                    return Err(stake_err);
                }
                // approve landed but stake definitively failed — revoke the residual allowance.
                tracing::error!(
                    "stake() failed after approve() succeeded; attempting to revoke allowance to avoid dangling approval"
                );
                match self.revoke_approval(self.hemi_prove_staking).await {
                    Ok(()) => Err(stake_err.context(
                        "Stake failed; previously-granted allowance was revoked",
                    )),
                    Err(revoke_err) => Err(stake_err.context(format!(
                        "Stake failed AND revoke of residual allowance failed: {revoke_err:#}. Manually set allowance to 0 via approve({}, 0).",
                        self.hemi_prove_staking
                    ))),
                }
            }
        }
    }
}

/// Whether `eth` (wei) pays for approving and staking at `max_fee` while keeping what the fulfils
/// of `held_locks` locks need ([`crate::gas::held_need`]): `Err` says how short, and that nothing
/// was sent.
pub fn stake_gas_check(
    address: Address,
    eth: u128,
    max_fee: u128,
    fulfill_gas_limit: u64,
    held_locks: usize,
) -> Result<()> {
    let flow = crate::gas::stake_flow_need(max_fee);
    let held = crate::gas::held_need(fulfill_gas_limit, max_fee, held_locks);
    let need = flow.saturating_add(held);
    if eth >= need {
        return Ok(());
    }
    let fmt = crate::gas::fmt_eth;
    if held_locks == 0 {
        anyhow::bail!(
            "Not enough ETH for gas: {address} holds {}, and approving and staking can take up to \
             {} at today's fees. Nothing was sent: send ETH to {address} and try again.",
            fmt(eth, false),
            fmt(flow, true),
        );
    }
    anyhow::bail!(
        "Not enough ETH for gas: {address} holds {}, and the fulfils of the {held_locks} lock(s) \
         the miner holds need {} of it at today's fees, plus up to {} for approving and staking \
         ({} in all). Staking now could spend the gas a held lock's fulfil needs, so nothing was \
         sent: send at least {} to {address}, or stake once the held jobs are done.",
        fmt(eth, false),
        fmt(held, true),
        fmt(flow, true),
        fmt(need, true),
        fmt(need - eth, true),
    );
}

/// Where a stake transaction whose receipt was not seen in time stands now
/// ([`ChainClient::stake_tx_state`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StakeTxState {
    /// Mined: `success` false is a revert (no HEMI moved).
    Mined { success: bool },
    /// At block `head`, a later nonce of this account had mined and this transaction had no
    /// receipt: another transaction took its nonce, so it can no longer land. One such answer is
    /// not proof: behind a load-balanced RPC the count and the receipt can come from replicas a
    /// block or two apart, so callers confirm it on a later look some blocks past `head` (and
    /// check the staked total at that block) before treating it as failed.
    Replaced { head: u64 },
    /// Neither yet: it may still land.
    Pending,
}

impl ChainClient {
    /// Look up the stake transaction `tx_hash` sent at `nonce` (a [`StakeUnobserved`]): its
    /// receipt, else whether this account's mined nonce (read at the head block, which a
    /// `Replaced` answer carries) has passed it.
    pub async fn stake_tx_state(
        &self,
        tx_hash: alloy::primitives::TxHash,
        nonce: u64,
    ) -> Result<StakeTxState> {
        use alloy::providers::Provider as _;
        let mined_state = |r: Option<alloy::rpc::types::TransactionReceipt>| {
            r.map(|r| StakeTxState::Mined {
                success: r.status(),
            })
        };
        let receipt = self
            .provider
            .get_transaction_receipt(tx_hash)
            .await
            .context("Failed to read the stake transaction's receipt")?;
        if let Some(state) = mined_state(receipt) {
            return Ok(state);
        }
        let head = self
            .provider
            .get_block_number()
            .await
            .context("Failed to read the head block")?;
        let mined = self
            .provider
            .get_transaction_count(self.address)
            .block_id(alloy::eips::BlockId::number(head))
            .await
            .context("Failed to read the account's mined nonce")?;
        if mined <= nonce {
            return Ok(StakeTxState::Pending);
        }
        // The nonce is used: by this transaction (mined between the two reads), or by another.
        let receipt = self
            .provider
            .get_transaction_receipt(tx_hash)
            .await
            .context("Failed to read the stake transaction's receipt")?;
        Ok(match mined_state(receipt) {
            Some(state) => state,
            None => StakeTxState::Replaced { head },
        })
    }

    /// `prover`'s staked total as of block `block` (a read pinned to that block: a replica that
    /// has not reached it fails the read rather than answering from an older state).
    pub async fn get_total_staked_at(&self, prover: Address, block: u64) -> Result<u128> {
        let staking = IHemiProveStaking::new(self.hemi_prove_staking, &*self.provider);
        let stake = staking
            .getProverStake(prover)
            .call()
            .block(alloy::eips::BlockId::number(block))
            .await
            .context("Failed to get prover stake")?;
        Ok(stake.totalStaked)
    }
}

/// How many times the stake's gas estimate pinned to the approve's block is tried, and the wait
/// between tries: a replica a block or two behind catches up in a few seconds.
const PINNED_ESTIMATE_TRIES: u32 = 4;
const PINNED_ESTIMATE_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The gas limit a stake right after an approve is sent with when its estimate pinned to the
/// approve's block could not run: about twice what `stake` takes, and with the approve and a
/// revoke still inside [`crate::gas::STAKE_FLOW_GAS`], the ETH the pre-flight checked for.
pub const FALLBACK_STAKE_GAS: u64 = 200_000;

/// Whether an `eth_sendRawTransaction` error means the node refused the transaction, so it was
/// not taken: a JSON-RPC answer naming a reason a node refuses a transaction for. Anything else
/// (a timeout, a reset connection, an HTTP error, an answer that the node already holds it or
/// that the nonce is used, which our own earlier copy may have done) may have come after the
/// node took it.
pub(crate) fn send_error_is_refusal(e: &alloy::transports::TransportError) -> bool {
    let Some(resp) = e.as_error_resp() else {
        return false;
    };
    let m = resp.message.to_ascii_lowercase();
    if m.contains("already known") || m.contains("known transaction") || m.contains("nonce too low")
    {
        return false;
    }
    [
        "insufficient funds",
        "underpriced",
        "fee too low",
        "tip too low",
        "less than block base fee",
        "intrinsic gas too low",
        "exceeds block gas limit",
        "gas limit reached",
        "nonce too high",
        "invalid sender",
        "invalid chain id",
        "oversized data",
    ]
    .iter()
    .any(|r| m.contains(r))
}

/// What [`ChainClient::approve_hemi_token`] and the stake say of a mined revert whose
/// call succeeds when it is run again.
const MINED_REVERT_GONE: &str = "the same call succeeds now, so what refused it has changed \
     since (another transaction of this account, or the contract's state): check `zkminer status` \
     and try again";

/// The contract refused a staking transaction before it was broadcast (an `eth_call` pre-check, or
/// the node's gas estimate): what it refused, in words. The transaction itself was not sent.
#[derive(Debug, Clone)]
pub struct StakingRefused {
    pub what: &'static str,
    pub reason: String,
}

impl std::fmt::Display for StakingRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the contract refused the {}: {} (the {} was not sent)",
            self.what, self.reason, self.what
        )
    }
}

impl std::error::Error for StakingRefused {}

/// The stake tx was accepted by the node but no receipt was observed within the timeout.
///
/// This is NOT "the stake failed" — it is "we do not know". `tx::await_receipt` returns
/// None after swallowing transient RPC errors and 429s, so the likeliest state is a tx
/// still sitting in the mempool. Callers must treat it as unresolved: do not revoke, do
/// not re-broadcast, and do not tell the operator that no funds moved.
#[derive(Debug)]
pub struct StakeUnobserved {
    pub tx_hash: alloy::primitives::TxHash,
    /// The nonce it was sent at ([`ChainClient::stake_tx_state`] tells later whether it landed).
    pub nonce: u64,
}

impl std::fmt::Display for StakeUnobserved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "stake receipt not confirmed (tx {:?}) — it MAY STILL BE PENDING; check the \
             staked total on-chain before retrying",
            self.tx_hash
        )
    }
}

impl std::error::Error for StakeUnobserved {}

// ─────────────────────────────────────────────────────────────────────────────
// Collateral headroom — "can I actually feed all my GPUs?"
// ─────────────────────────────────────────────────────────────────────────────

/// A balance in HEMI with 2 decimals, rounded down (what you have, never overstated).
fn fmt_hemi_floor(wei: U256) -> String {
    let wei = u128::try_from(wei).unwrap_or(u128::MAX);
    const ONE: u128 = 1_000_000_000_000_000_000;
    format!("{}.{:02}", wei / ONE, (wei % ONE) / (ONE / 100))
}

/// Render a wei amount as HEMI with 2 decimals, rounded UP.
///
/// Lives here, beside the `Headroom` that produces the shortfall, because THREE call sites
/// paste this exact string into `zkminer stake`: the headless log, the TUI log pane, and the
/// dashboard verdict. Two hand-maintained copies of the same sentence is how the log copy
/// once told operators to `stake 1` when they were 4.25 short; two copies of the ROUNDING
/// would be the same class of bug, and silent — a floored copy renders S as S-e, and staking
/// S-e leaves the slot unfundable with the warning repeating at "short ~0.00".
pub fn fmt_hemi_ceil(wei: u128) -> String {
    const ONE_HEMI_WEI: u128 = 1_000_000_000_000_000_000;
    let unit = ONE_HEMI_WEI / 100;
    let cents = wei / unit + u128::from(!wei.is_multiple_of(unit));
    format!("{}.{:02}", cents / 100, cents % 100)
}

/// How many proving slots the operator's collateral can currently fund.
///
/// WHY THIS EXISTS: a miner can lose ~50% of throughput indefinitely with no warning.
/// For example, 2 GPUs with `max_concurrent_proofs=2` but `in_flight` never exceeding 1/2
/// because available collateral is 295.75 HEMI against the 300.00 needed for two concurrent
/// claims — short by 4.25 HEMI, with 444,804 HEMI sitting in the wallet. A warning gated on
/// "claimed nothing this tick" stays silent through thousands of DEBUG skips, because it
/// only ever detects TOTAL starvation, never this partial under-funding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Headroom {
    /// Slots we can fund right now: those already running, plus what the free collateral buys.
    pub fundable: usize,
    /// Slots we WANT to fund — `min(max_concurrent_proofs, detected proving GPUs)`.
    pub wanted: usize,
    /// HEMI needed to fund ONE more slot. Zero when not short.
    pub shortfall: u128,
}

impl Headroom {
    /// True when collateral — not the market, not a dead worker — is what is idling a GPU.
    /// Callers MUST additionally require that a job was actually blocked for collateral,
    /// or this cries wolf on an empty market.
    pub fn is_starved(&self) -> bool {
        self.fundable < self.wanted
    }
}

/// Compute headroom from the **on-chain** available figure.
///
/// `available` MUST be `StakeInfo::available_collateral` **less anything reserved since that
/// snapshot was taken**, and `funded` MUST count the SAME set. Pairing a tick-start
/// `available` with a post-claim `funded` counts this tick's claims twice and inflates
/// `fundable` by exactly the number of claims made — which silently cancels a one-slot
/// shortfall (partial under-funding goes undetected). It is NOT the brain's tick residual
/// either (that double-counts in the other direction).
/// Measured against the live contract: `locked` already includes live in-flight locks
/// (`in_flight 2/2` → locked = baseline + 2 x per_claim), so `available` already nets them.
/// The brain additionally subtracts `Σ(in_flight)` on purpose — its fail-safe in `run.rs` —
/// which double-counts by up to one reservation. Feeding that residual in here would inherit
/// the double-count and over-warn.
///
/// `per_claim` is an UPPER bound (the auction gate reserves at `max_price`), so `fundable`
/// is conservative and `shortfall` is a ceiling. Say so when reporting it.
///
/// `anything_affordable`: false when the tick could not fund even one claim. Without this,
/// a tiny `per_claim` fallback makes `fundable` clamp to `wanted` and silently re-hides
/// TOTAL starvation — the one case the old predicate did catch.
pub fn collateral_headroom(
    available: u128,
    per_claim: u128,
    funded: usize,
    wanted: usize,
    anything_affordable: bool,
) -> Headroom {
    if per_claim == 0 {
        // No basis to judge; report "not starved" rather than invent a verdict.
        return Headroom {
            fundable: wanted,
            wanted,
            shortfall: 0,
        };
    }
    let extra = if anything_affordable {
        (available / per_claim) as usize
    } else {
        0
    };
    let fundable = funded.saturating_add(extra).min(wanted);
    // Deficit for ONE more slot, on the non-saturating on-chain figure. Deliberately NOT
    // `wanted * per_claim - available`, which re-charges for slots already funded: that form
    // would read 154.25 instead of 4.25 — a 36x over-recommendation into a contract whose
    // exit is delayed.
    // Marginal cost of the NEXT slot. `per_claim - available` is only correct while
    // `available < per_claim`; once `available >= per_claim` it saturates to 0 and the
    // message becomes "short ~0.00 HEMI … stake more", which is self-contradictory and
    // unactionable. Reachable on a 4-slot rig with available=250, per_claim=100: two slots
    // fundable, true cost of the third is 50, the saturating form said 0.
    // The remainder form is correct in both regimes and yields `per_claim` on an exact
    // multiple, which is right — a full further claim must be funded.
    let shortfall = if fundable >= wanted {
        0
    } else if !anything_affordable {
        // The veto says this tick could not fund even ONE claim, so `available % per_claim`
        // is demonstrably not spendable toward the next slot — crediting it understates the
        // ask, and following the understated advice makes the number go UP on the next tick:
        //   (195, per_claim 50, affordable=false) -> "short 5.00"
        //   stake 5 -> (200, ...)                 -> "short 50.00"
        // Two stop/stake/restart cycles, wrong both times. A full claim is the honest ask.
        // (When Σ(in_flight) happens to be exactly 1 x per_claim, the remainder equals the
        // residual, so either form gives the same number — but that is coincidence, not
        // correctness.)
        per_claim
    } else {
        // Marginal cost of the NEXT slot, correct in both regimes; yields `per_claim` on an
        // exact multiple, which is right — a full further claim must be funded.
        per_claim - (available % per_claim)
    };
    Headroom {
        fundable,
        wanted,
        shortfall,
    }
}

#[cfg(test)]
mod headroom_tests {

    /// Obeying the advice must BUY something: either it funds another slot, or the ask does
    /// not grow. Both together failing is the defect — with the tick veto set, `shortfall`
    /// credited `available % per_claim` toward a slot the veto had just declared unfundable,
    /// so "short 5.00" became "short 50.00" after staking 5 with NO slot gained. Two
    /// stop/stake/restart cycles, wrong number both times.
    ///
    /// Note the ask legitimately GROWS when progress was made: at available 250 / per_claim
    /// 100 / wanted 4, staking the advised 50 buys the third slot and the fourth then costs a
    /// full 100. That is the advice working, not failing — which is why the assertion is
    /// "progress OR no increase" and not the tempting "never increases".
    #[test]
    fn following_the_advice_never_increases_the_shortfall() {
        const HEMI: u128 = 1_000_000_000_000_000_000;
        for (available, per_claim, funded, wanted, affordable) in [
            (195 * HEMI, 50 * HEMI, 1, 2, false), // the reported case
            (295 * HEMI, 10 * HEMI, 0, 2, false), // total starvation, tiny per_claim
            (145 * HEMI, 150 * HEMI, 1, 2, true), // the partial under-funding case
            (250 * HEMI, 100 * HEMI, 0, 4, true), // multi-slot, remainder regime
            (0, 50 * HEMI, 0, 2, false),
        ] {
            let h = collateral_headroom(available, per_claim, funded, wanted, affordable);
            if !h.is_starved() {
                continue;
            }
            assert!(h.shortfall > 0, "starved but asked for nothing: {h:?}");
            // Stake exactly what we were told, then re-evaluate on the same basis.
            let after = collateral_headroom(
                available + h.shortfall,
                per_claim,
                funded,
                wanted,
                affordable,
            );
            let progressed = after.fundable > h.fundable;
            assert!(
                progressed || after.shortfall <= h.shortfall,
                "advice bought nothing AND raised the ask: {} -> {} with fundable stuck at {} \
                 (available {available}, per_claim {per_claim}, affordable {affordable})",
                h.shortfall,
                after.shortfall,
                h.fundable,
            );
        }
    }
    use super::*;
    const H: u128 = 1_000_000_000_000_000_000; // 1 HEMI

    /// A realistic partial-starvation case. Must report 1-of-2 and a 4.25 HEMI shortfall.
    #[test]
    fn replays_the_2026_08_08_incident() {
        // 1 job live; on-chain available already nets its 150 lock.
        let h = collateral_headroom(145_750 * H / 1000, 150 * H, 1, 2, true);
        assert_eq!(h.fundable, 1, "second slot is not fundable");
        assert_eq!(h.wanted, 2);
        assert!(h.is_starved());
        assert_eq!(h.shortfall, 4_250 * H / 1000, "must be 4.25, not 154.25");
    }

    /// The call site pairs a TICK-START `available` with a POST-claim `funded`. Netting out
    /// this tick's reservations is what makes the two describe the same instant; without it
    /// `fundable` is inflated by the number of claims made and a one-slot shortfall is
    /// silently cancelled.
    #[test]
    fn tick_start_available_must_be_net_of_this_ticks_claims() {
        let avail_tick_start = 295_750 * H / 1000;
        let per_claim = 150 * H;
        // WRONG pairing: reports healthy.
        let wrong = collateral_headroom(avail_tick_start, per_claim, 1, 2, true);
        assert!(
            !wrong.is_starved(),
            "documents the bug: silent on the incident tick"
        );
        // RIGHT pairing: available net of the claim just made.
        let right = collateral_headroom(avail_tick_start - per_claim, per_claim, 1, 2, true);
        assert!(right.is_starved(), "must detect the incident");
        assert_eq!(right.shortfall, 4_250 * H / 1000);
    }

    /// `shortfall` is the MARGINAL cost of the next slot in BOTH regimes. The old
    /// `per_claim - available` saturated to 0 whenever available >= per_claim, producing
    /// "short ~0.00 HEMI ... stake more".
    #[test]
    fn shortfall_is_marginal_even_when_available_exceeds_one_claim() {
        let h = collateral_headroom(250 * H, 100 * H, 0, 4, true);
        assert_eq!(h.fundable, 2);
        assert!(h.is_starved());
        assert_eq!(h.shortfall, 50 * H, "cost of the 3rd slot, not 0");
    }

    /// A rich wallet that declined on profit/risk must NOT be told to stake.
    #[test]
    fn rich_wallet_declining_on_profit_is_not_a_stake_problem() {
        // any_affordable=true because collateral was fine; the skips were for other reasons.
        let h = collateral_headroom(10_000 * H, 150 * H, 0, 2, true);
        assert!(
            !h.is_starved(),
            "plenty of collateral: not a staking problem"
        );
    }

    #[test]
    fn healthy_when_collateral_suffices() {
        let h = collateral_headroom(795 * H, 150 * H, 0, 2, true);
        assert_eq!((h.fundable, h.shortfall), (2, 0));
        assert!(!h.is_starved());
    }

    /// A tiny `per_claim` must not re-hide TOTAL starvation: without the affordability
    /// veto the division would clamp `fundable` to `wanted` and report healthy.
    #[test]
    fn total_starvation_is_not_masked_by_a_tiny_per_claim() {
        let h = collateral_headroom(295 * H, 10 * H, 0, 2, /* anything_affordable */ false);
        assert_eq!(
            h.fundable, 0,
            "nothing was affordable, so nothing is fundable"
        );
        assert!(h.is_starved());
    }

    #[test]
    fn never_divides_by_zero_and_never_exceeds_wanted() {
        assert!(!collateral_headroom(0, 0, 0, 2, true).is_starved());
        let h = collateral_headroom(10_000 * H, H, 1, 2, true);
        assert_eq!(h.fundable, 2, "clamped to wanted");
    }

    #[test]
    fn zero_wanted_is_never_starved() {
        assert!(!collateral_headroom(0, 150 * H, 0, 0, true).is_starved());
    }
}

#[cfg(test)]
mod stake_gas_tests {
    use super::*;

    const GWEI: u128 = 1_000_000_000;

    /// Beside held locks, the stake must leave their fulfils' gas: the pre-flight asks for both, and
    /// says so; with none held it asks for the stake flow alone, as before.
    #[test]
    fn the_stake_keeps_the_gas_held_locks_need() {
        let us = Address::repeat_byte(0x11);
        let fee = GWEI;
        let flow = crate::gas::stake_flow_need(fee);
        let held = crate::gas::held_need(10_000_000, fee, 2);
        assert!(stake_gas_check(us, flow, fee, 10_000_000, 0).is_ok());
        let alone = stake_gas_check(us, flow - 1, fee, 10_000_000, 0).unwrap_err();
        assert!(format!("{alone}").contains("Nothing was sent"), "{alone}");
        // Enough for the stake, not for the stake and the two held fulfils.
        let short = format!(
            "{}",
            stake_gas_check(us, flow + held - 1, fee, 10_000_000, 2).unwrap_err()
        );
        assert!(
            short.contains("the 2 lock(s) the miner holds") && short.contains("nothing was sent"),
            "{short}"
        );
        assert!(stake_gas_check(us, flow + held, fee, 10_000_000, 2).is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::transports::{RpcError, TransportErrorKind};

    fn answered(message: &str) -> alloy::transports::TransportError {
        RpcError::ErrorResp(alloy_json_rpc::ErrorPayload {
            code: -32000,
            message: message.to_string().into(),
            data: None,
        })
    }

    #[test]
    fn only_a_node_answer_naming_a_refusal_means_the_stake_was_not_taken() {
        for refused in [
            "insufficient funds for gas * price + value",
            "replacement transaction underpriced",
            "max fee per gas less than block base fee",
            "intrinsic gas too low",
            "nonce too high",
        ] {
            assert!(send_error_is_refusal(&answered(refused)), "{refused}");
        }
        // It may be at the node: an answer that it is held or its nonce used, an unknown answer,
        // or no answer at all.
        for maybe in [
            "already known",
            "known transaction: 0xab",
            "nonce too low: next nonce 8, tx nonce 7",
            "internal error",
            "request timed out",
        ] {
            assert!(!send_error_is_refusal(&answered(maybe)), "{maybe}");
        }
        assert!(!send_error_is_refusal(&TransportErrorKind::custom_str(
            "error sending request: connection reset"
        )));
        assert!(!send_error_is_refusal(&RpcError::Transport(
            TransportErrorKind::HttpError(alloy::transports::HttpError {
                status: 502,
                body: "bad gateway".into(),
            })
        )));
    }
}
