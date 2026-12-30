//! `zkminer stake` beside a running miner (H20): the stake is asked of the miner, which sends it
//! through its own transactions, instead of from a second process on the same key (which would
//! take a nonce the miner may already have broadcast on: `signer_guard`).
//!
//! The request is a file, `~/.zkminer/stake-request`, created private to this user (the key file's
//! rule, `zkminer_config::wallet::create_private`) and never replaced: one waits at a time. It names
//! the amount, the prover address and chain it is for, when it was written, and an id. The miner
//! takes it within a second (renaming it away is the acknowledgement), checks it — private still,
//! for its own address and chain, at most a few minutes old, no stake already under way, and an
//! amount no more than the wallet holds and no more than what holds claims back or one more job at
//! once needs (`MinerState::stake_request_cap`) — logs it as a page (`STAKE-REQUEST`), stakes, and
//! answers in `~/.zkminer/stake-response.<id>`: `ok: <what was staked, the transaction>`,
//! `refused: <why>` (nothing staked), or `unknown: <why>` (sent, and not yet seen to land or fail:
//! it may still land). A larger stake is for `zkminer stake` with the miner stopped, which asks on
//! its own. Anyone who can write `~/.zkminer` can already stop the miner; the cap bounds what such a
//! file could move, and only into this prover's own stake.

use alloy::primitives::Address;
use anyhow::{bail, Context, Result};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zkminer_chain::staking::fmt_hemi_ceil;
use zkminer_tui::stake::StakeError;

use super::run::zkminer_home;

/// A request older than this when the miner reads it is not acted on: whoever wrote it has stopped
/// waiting, and the shortfall it was sized for may be gone.
pub(crate) const STALE_AFTER_SECS: u64 = 180;

/// How long `zkminer stake` waits for the miner to take the request.
const TAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long it waits for the answer once taken: the miner's longest hold for fulfils being sent
/// (`zkminer_tui::stake::HOLD`), and the approve and stake receipts after it.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20 * 60);

/// The first line of a request, so nothing else is read as one.
const MAGIC: &str = "zkminer-stake-request 1";

pub(crate) fn stake_request_path_in(home: &Path) -> PathBuf {
    home.join("stake-request")
}

/// Where the miner moves a request it takes, while it reads it.
fn taken_path_in(home: &Path) -> PathBuf {
    home.join("stake-request.taken")
}

fn response_path_in(home: &Path, id: &str) -> PathBuf {
    home.join(format!("stake-response.{id}"))
}

/// A stake asked of the running miner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StakeRequest {
    /// Names the answer file: letters, digits and `-` only.
    pub id: String,
    /// Wei.
    pub amount: u128,
    /// The prover it is for: the miner refuses a request for another key.
    pub address: Address,
    pub chain_id: u64,
    /// Unix seconds when it was written.
    pub created: u64,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl StakeRequest {
    pub(crate) fn new(amount: u128, address: Address, chain_id: u64) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        Self {
            id: format!("{}-{}-{nanos}", std::process::id(), unix_now()),
            amount,
            address,
            chain_id,
            created: unix_now(),
        }
    }

    fn to_text(&self) -> String {
        format!(
            "{MAGIC}\nid={}\namount_wei={}\naddress={:#x}\nchain_id={}\ncreated={}\n",
            self.id, self.amount, self.address, self.chain_id, self.created
        )
    }

    /// Parse a request; `Err` says what is wrong with it, with its id when that much was readable
    /// (so the refusal reaches the one who asked).
    fn parse(text: &str) -> Result<Self, (Option<String>, String)> {
        let mut lines = text.lines();
        if lines.next().map(str::trim) != Some(MAGIC) {
            return Err((None, "not a stake request".into()));
        }
        let field = |name: &str| -> Option<String> {
            text.lines().find_map(|l| {
                l.trim()
                    .strip_prefix(&format!("{name}="))
                    .map(str::to_string)
            })
        };
        let id = field("id").filter(|id| {
            !id.is_empty()
                && id.len() <= 64
                && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
        let Some(id) = id else {
            return Err((None, "the request has no usable id".into()));
        };
        let bad = |what: &str| {
            (
                Some(id.clone()),
                format!("the request's {what} is unreadable"),
            )
        };
        let amount = field("amount_wei")
            .and_then(|v| v.parse::<u128>().ok())
            .ok_or_else(|| bad("amount"))?;
        let address = field("address")
            .and_then(|v| v.parse::<Address>().ok())
            .ok_or_else(|| bad("address"))?;
        let chain_id = field("chain_id")
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| bad("chain id"))?;
        let created = field("created")
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| bad("time"))?;
        Ok(Self {
            id,
            amount,
            address,
            chain_id,
            created,
        })
    }
}

/// Write `req` as the request in `home`, private to this user, refusing if one is waiting already:
/// written in full to a private file of our own first, then linked into place, which fails rather
/// than replace another's (and the miner never reads half a request).
pub(crate) fn write_request(home: &Path, req: &StakeRequest) -> Result<()> {
    let path = stake_request_path_in(home);
    let tmp = home.join(format!("stake-request.tmp{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut file = zkminer_config::wallet::create_private(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    let written = file
        .write_all(req.to_text().as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("write {}", tmp.display()));
    }
    let linked = std::fs::hard_link(&tmp, &path);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!(
            "another stake request is waiting for the miner in {}; nothing was asked. Wait for it \
             to be answered (or remove the file if no `zkminer stake` is waiting on it).",
            path.display()
        ),
        Err(e) => Err(e).with_context(|| format!("write {}", path.display())),
    }
}

/// Withdraw our request if the miner has not taken it: `true` when it was still there and is now
/// gone, `false` when it was taken (or replaced by another's, which is left alone).
fn withdraw_request(home: &Path, id: &str) -> bool {
    let path = stake_request_path_in(home);
    match std::fs::read_to_string(&path) {
        Ok(text) if StakeRequest::parse(&text).is_ok_and(|r| r.id == id) => {
            std::fs::remove_file(&path).is_ok()
        }
        _ => false,
    }
}

/// What the miner found in the request file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Taken {
    Request(StakeRequest),
    /// Not acted on: why, and the id to answer when it was readable.
    Unusable {
        id: Option<String>,
        why: String,
    },
}

/// Take a waiting request from `home`, if there is one: move it away (which tells `zkminer stake`
/// it was seen), check it is still private to this user, read and remove it.
pub(crate) fn take_request(home: &Path) -> Option<Taken> {
    let path = stake_request_path_in(home);
    let taken = taken_path_in(home);
    let _ = std::fs::remove_file(&taken);
    match std::fs::rename(&path, &taken) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!("cannot take the stake request {}: {e}", path.display());
            return None;
        }
    }
    let private = zkminer_config::wallet::ensure_private_file(&taken);
    let text = std::fs::read_to_string(&taken);
    let _ = std::fs::remove_file(&taken);
    let text = match text {
        Ok(t) => t,
        Err(e) => {
            return Some(Taken::Unusable {
                id: None,
                why: format!("the request could not be read: {e}"),
            })
        }
    };
    let parsed = StakeRequest::parse(&text);
    if let Err(e) = private {
        return Some(Taken::Unusable {
            id: parsed.ok().map(|r| r.id),
            why: format!("{e:#}, so it is not acted on"),
        });
    }
    Some(match parsed {
        Ok(r) => Taken::Request(r),
        Err((id, why)) => Taken::Unusable { id, why },
    })
}

/// What a request is checked against in the miner.
pub(crate) struct MinerView {
    pub address: Address,
    pub chain_id: u64,
    /// `MinerState::stake_request_cap`.
    pub cap: Option<u128>,
    pub now: u64,
}

/// Whether the miner acts on `req` (`Err`: why not, in words for the one who asked). The balance,
/// a stake already under way and a stop are checked where the stake starts
/// (`MinerState::begin_stake`).
pub(crate) fn vet(req: &StakeRequest, miner: &MinerView) -> Result<(), String> {
    let age = miner.now.saturating_sub(req.created);
    if age > STALE_AFTER_SECS || req.created > miner.now + 60 {
        return Err(format!(
            "the request was written {age}s ago, more than the {STALE_AFTER_SECS}s a request is \
             good for; nothing was sent"
        ));
    }
    if req.address != miner.address {
        return Err(format!(
            "this miner signs as {:#x}, and the request is for {:#x}; nothing was sent (run \
             `zkminer stake` with the running miner's config)",
            miner.address, req.address
        ));
    }
    if req.chain_id != miner.chain_id {
        return Err(format!(
            "this miner is on chain {}, and the request is for chain {}; nothing was sent",
            miner.chain_id, req.chain_id
        ));
    }
    let Some(cap) = miner.cap else {
        return Err(
            "the miner has not read its stake and the deployment's floor yet; nothing \
                    was sent, try again in a minute"
                .into(),
        );
    };
    if req.amount > cap {
        return Err(format!(
            "{} HEMI is more than the running miner stakes on request: at most {} HEMI (what holds \
             its claims back, or the stake for one more job at once). Nothing was sent. Ask for \
             that, or stop the miner (`zkminer stop`) and run `zkminer stake {}`, which asks on \
             its own.",
            fmt_hemi_ceil(req.amount),
            fmt_hemi_ceil(cap),
            fmt_hemi_ceil(req.amount)
        ));
    }
    Ok(())
}

/// Answer request `id` in `home`: written in full to a temp file of this request's own (created
/// new, private), then renamed into place, so it is never read half-written and two answers being
/// written at once (one stake's, and a refusal of another request meanwhile) cannot swap.
pub(crate) fn write_response(home: &Path, id: &str, answer: &Result<String, StakeError>) {
    let text = match answer {
        Ok(what) => format!("ok: {what}"),
        Err(StakeError::Refused(why)) => format!("refused: {why}"),
        Err(StakeError::Unknown(why)) => format!("unknown: {why}"),
    };
    let path = response_path_in(home, id);
    let tmp = home.join(format!("stake-response.{id}.tmp"));
    let written = (|| {
        // One left by a miner that died mid-write is this request's own: replace it.
        let _ = std::fs::remove_file(&tmp);
        let mut file = zkminer_config::wallet::create_private(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, &path)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        tracing::warn!("cannot answer the stake request in {}: {e}", path.display());
    }
}

/// What a request's stake is said to be asked by (`zkminer_tui::stake::stake_with_client`'s
/// origin): a stake in flight with another origin (the Wallet tab, the wizard) is not a request's.
const ORIGIN: &str = "`zkminer stake`";

/// The ids of the requests taken and not answered yet: a stake under way, or one done whose
/// read-backs still run. Keyed by id, so no request's task can drop another's answer; a stop that
/// ends the miner before a stake does answers them ([`answer_unfinished`]).
static ANSWERING: Mutex<std::collections::BTreeSet<String>> =
    Mutex::new(std::collections::BTreeSet::new());

fn answering() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<String>> {
    ANSWERING.lock().unwrap_or_else(|p| p.into_inner())
}

/// Whether a request's stake is under way or done but not answered yet (its read-backs run after
/// the stake ends): a stop waits a little for the answer before the miner exits, and no other
/// request is taken meanwhile (it would be sized against the stake and balance from before).
pub(crate) fn answer_pending() -> bool {
    !answering().is_empty()
}

/// Mark `id` as taken and not answered: `false` when one is already (nothing is marked).
fn begin_answer(id: &str) -> bool {
    let mut a = answering();
    if !a.is_empty() {
        return false;
    }
    a.insert(id.to_string());
    true
}

/// Unmark `id`: `true` when it was still to be answered (a stop did not answer it already).
fn end_answer(id: &str) -> bool {
    answering().remove(id)
}

/// The miner exits with a stake under way (`action`, from `zkminer_tui::stake`): answer the
/// requests it was for, if any (`unknown:` once something was sent, `refused:` before), so
/// `zkminer stake` says what to check instead of waiting for a miner that is gone.
pub(crate) fn answer_unfinished(action: &zkminer_tui::state::StakeActionView) {
    answer_unfinished_in(&zkminer_home(), action);
}

fn answer_unfinished_in(home: &Path, action: &zkminer_tui::state::StakeActionView) {
    // Another origin's stake (the Wallet tab's) says nothing of a request's, whose stake has ended
    // and whose own answer follows its read-backs.
    if action.origin != ORIGIN {
        return;
    }
    let ids = std::mem::take(&mut *answering());
    let answer = match zkminer_tui::stake::outstanding_note(action) {
        Some(note) => StakeError::Unknown(note),
        None => StakeError::Refused(
            "the miner stopped before sending the stake; nothing was sent".into(),
        ),
    };
    for id in ids {
        write_response(home, &id, &Err(answer.clone()));
    }
}

/// A stake request left from before this miner started is not this miner's to act on: remove it
/// unread (and a half-taken one).
pub(crate) fn remove_stale_request() {
    let home = zkminer_home();
    for path in [stake_request_path_in(&home), taken_path_in(&home)] {
        match std::fs::remove_file(&path) {
            Ok(()) => tracing::warn!(
                "removed a stake request ({}) left from before this start, unread",
                path.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(
                "cannot remove the old stake request {}: {e}",
                path.display()
            ),
        }
    }
}

/// Take the requests `zkminer stake` leaves, once a second, for the life of the miner: check each
/// ([`vet`]), and stake one that passes through the miner's own client
/// (`zkminer_tui::stake::stake_with_client`), answering each.
pub(crate) fn spawn_watcher(
    client: zkminer_chain::client::ChainClient,
    state: zkminer_tui::state::SharedState,
) {
    tokio::spawn(async move {
        let home = zkminer_home();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        // After a stall (a sleep of the PC) the next look, not every missed one.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let h = home.clone();
            let Some(taken) = tokio::task::spawn_blocking(move || take_request(&h))
                .await
                .ok()
                .flatten()
            else {
                continue;
            };
            let req = match taken {
                Taken::Request(r) => r,
                Taken::Unusable { id, why } => {
                    tracing::warn!("ignored a stake request: {why}");
                    if let Some(id) = id {
                        write_response(&home, &id, &Err(StakeError::Refused(why)));
                    }
                    continue;
                }
            };
            let cap = state.read().await.stake_request_cap();
            let view = MinerView {
                address: client.address,
                chain_id: client.chain_id,
                cap,
                now: unix_now(),
            };
            if let Err(why) = vet(&req, &view) {
                tracing::warn!(
                    "refused a `zkminer stake` request for {} HEMI: {why}",
                    fmt_hemi_ceil(req.amount)
                );
                write_response(&home, &req.id, &Err(StakeError::Refused(why)));
                continue;
            }
            // Refused at once when another stake is under way (one at a time), one sent may still
            // land, or another request is not answered yet (its read-backs): only one that may go
            // ahead is paged.
            let busy = state.read().await.stake_busy_reason();
            if let Some(busy) = busy {
                write_response(&home, &req.id, &Err(StakeError::Refused(busy)));
                continue;
            }
            if !begin_answer(&req.id) {
                write_response(
                    &home,
                    &req.id,
                    &Err(StakeError::Refused(
                        "another `zkminer stake` request is still being finished (its stake and \
                         balance read back): one at a time; nothing was sent"
                            .into(),
                    )),
                );
                continue;
            }
            tracing::error!(
                "PAGE: STAKE-REQUEST: staking {} HEMI from {} (asked by `zkminer stake`; it is sent \
                 once no fulfil or release is being sent)",
                fmt_hemi_ceil(req.amount),
                stake_request_path_in(&home).display()
            );
            let (client, state, home) = (client.clone(), state.clone(), home.clone());
            tokio::spawn(async move {
                let answer =
                    zkminer_tui::stake::stake_with_client(&state, &client, req.amount, ORIGIN)
                        .await;
                // Unless a stop answered it already (`answer_unfinished`).
                if end_answer(&req.id) {
                    write_response(&home, &req.id, &answer);
                }
            });
        }
    });
}

/// `zkminer stake` with a miner running in this home: confirm, ask it, and print its answer.
pub(crate) async fn ask_running_miner(
    client: &zkminer_chain::client::ChainClient,
    wei: u128,
    yes: bool,
) -> Result<()> {
    let home = zkminer_home();
    println!();
    println!(
        "A miner is running in {} (it holds miner.lock). This asks it to stake, with its own \
         transactions, so they cannot clash with its job transactions; it sends the stake once no \
         fulfil or release of its own is being sent. It stakes at most what holds its claims back, \
         or the stake for one more job at once.",
        home.display()
    );
    super::signer_guard::confirm(
        &format!(
            "Ask the running miner to stake {} HEMI? Staked HEMI comes back only 7 days after an \
             unstake (`zkminer unstake`, then `zkminer withdraw`).",
            super::stake::fmt_hemi(wei)
        ),
        yes,
    )?;
    let req = StakeRequest::new(wei, client.address, client.chain_id);
    // Waits in sleeps (up to the miner's longest hold): off the runtime's threads.
    let answer = tokio::task::spawn_blocking(move || {
        send_and_wait(&home, &req, super::stop::instance_running)
    })
    .await
    .context("the wait for the miner's answer stopped")??;
    println!("The miner {answer}");
    // Staked, but a miner on this key would hold every claim for gas: say so now.
    if let Some(warning) = client.eth_short_of_a_claim().await {
        println!();
        println!("WARNING: {warning}");
    }
    Ok(())
}

/// Write `req`, wait for the miner (`running`: whether it still holds the lock) to take it and to
/// answer, and return the answer (`Err` for a refusal, a stake not confirmed, or no answer).
fn send_and_wait(
    home: &Path,
    req: &StakeRequest,
    running: impl Fn() -> Result<bool>,
) -> Result<String> {
    write_request(home, req)?;
    let path = stake_request_path_in(home);
    let started = Instant::now();
    let mut last_check = Instant::now();
    while path.exists() && withdraw_check_pending(home, &req.id) {
        if last_check.elapsed() >= Duration::from_secs(2) {
            last_check = Instant::now();
            if !running()? {
                withdraw_request(home, &req.id);
                bail!(
                    "the miner exited without taking the request; it is withdrawn and nothing was \
                     sent. Run `zkminer stake` again (with no miner running it stakes itself)."
                );
            }
        }
        if started.elapsed() >= TAKE_TIMEOUT {
            if withdraw_request(home, &req.id) {
                bail!(
                    "the process holding {} did not take the request in {}s (a miner still \
                     starting, or one from before stake requests existed); it is withdrawn and \
                     nothing was sent",
                    home.join("miner.lock").display(),
                    TAKE_TIMEOUT.as_secs()
                );
            }
            break; // taken just now
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    // The stake is the miner's to send now: ending this command does not withdraw it.
    println!(
        "The miner took the request; waiting for its answer (Ctrl+C stops waiting; it does not \
         cancel the stake)..."
    );
    let response = response_path_in(home, &req.id);
    let taken = Instant::now();
    let mut last_note = Instant::now();
    let answer = loop {
        if let Ok(text) = std::fs::read_to_string(&response) {
            let _ = std::fs::remove_file(&response);
            break text;
        }
        if taken.elapsed() >= ANSWER_TIMEOUT || !running()? {
            bail!(
                "the miner took the request but did not answer (it may have exited, or it is \
                 still waiting): it may yet stake {} HEMI, so check its dashboard, its log or \
                 `zkminer status` before asking again",
                fmt_hemi_ceil(req.amount)
            );
        }
        if last_note.elapsed() >= Duration::from_secs(30) {
            last_note = Instant::now();
            println!(
                "still waiting ({}s): it holds the stake while a fulfil or release of its own is \
                 being sent",
                taken.elapsed().as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(250));
    };
    if let Some(why) = answer.strip_prefix("refused: ") {
        bail!("the miner refused the request: {why}");
    }
    if let Some(why) = answer.strip_prefix("unknown: ") {
        bail!(
            "the miner sent the stake but could not confirm it: {why}. It may still land: check \
             `zkminer status` (the staked total) before running `zkminer stake` again."
        );
    }
    Ok(answer.strip_prefix("ok: ").unwrap_or(&answer).to_string())
}

/// Whether the request file still holds our request (`id`); a different one there means ours was
/// taken and another `zkminer stake` wrote its own.
fn withdraw_check_pending(home: &Path, id: &str) -> bool {
    std::fs::read_to_string(stake_request_path_in(home))
        .is_ok_and(|t| StakeRequest::parse(&t).is_ok_and(|r| r.id == id))
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: u128 = 1_000_000_000_000_000_000;

    fn us() -> Address {
        Address::repeat_byte(0x11)
    }

    fn view(cap: Option<u128>) -> MinerView {
        MinerView {
            address: us(),
            chain_id: 743111,
            cap,
            now: 1_000_000,
        }
    }

    fn req(amount: u128, created: u64) -> StakeRequest {
        StakeRequest {
            id: "42-1-7".into(),
            amount,
            address: us(),
            chain_id: 743111,
            created,
        }
    }

    #[test]
    fn a_request_round_trips_and_junk_is_refused() {
        let r = StakeRequest::new(150 * H, us(), 743111);
        assert_eq!(StakeRequest::parse(&r.to_text()), Ok(r.clone()));
        assert!(StakeRequest::parse("drain").is_err());
        // An id that could name another path is not used for the answer.
        let evil = r.to_text().replace(&r.id, "../../x");
        assert_eq!(StakeRequest::parse(&evil).unwrap_err().0, None);
        let bad = r.to_text().replace("amount_wei=", "amount_wei=x");
        assert_eq!(StakeRequest::parse(&bad).unwrap_err().0, Some(r.id.clone()));
    }

    /// Stale, someone else's, another chain's, or above the cap: refused, nothing sent.
    #[test]
    fn the_miner_vets_age_key_chain_and_cap() {
        let v = view(Some(150 * H));
        assert_eq!(vet(&req(150 * H, 1_000_000 - 10), &v), Ok(()));
        let stale = vet(&req(H, 1_000_000 - STALE_AFTER_SECS - 1), &v).unwrap_err();
        assert!(stale.contains("nothing was sent"), "{stale}");
        assert!(
            vet(&req(H, 1_000_000 + 3600), &v).is_err(),
            "from the future"
        );
        let other = StakeRequest {
            address: Address::repeat_byte(0x22),
            ..req(H, 1_000_000)
        };
        assert!(vet(&other, &v).unwrap_err().contains("signs as"));
        let chain = StakeRequest {
            chain_id: 43111,
            ..req(H, 1_000_000)
        };
        assert!(vet(&chain, &v).unwrap_err().contains("chain"));
        let over = vet(&req(150 * H + 1, 1_000_000), &v).unwrap_err();
        assert!(over.contains("at most 150.00 HEMI"), "{over}");
        assert!(over.contains("zkminer stop"), "{over}");
        assert!(vet(&req(H, 1_000_000), &view(None))
            .unwrap_err()
            .contains("try again"));
    }

    /// The request is private to this user; one waits at a time; taking it removes it; an answer
    /// comes back by id.
    #[test]
    fn requests_are_private_one_at_a_time_and_answered_by_id() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let r = req(10 * H, unix_now());
        write_request(home, &r).unwrap();
        let path = stake_request_path_in(home);
        zkminer_config::wallet::ensure_private_file(&path).expect("private");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let second = write_request(home, &StakeRequest::new(H, us(), 743111)).unwrap_err();
        assert!(format!("{second:#}").contains("another stake request is waiting"));
        assert!(withdraw_check_pending(home, &r.id));
        assert_eq!(take_request(home), Some(Taken::Request(r.clone())));
        assert!(!path.exists());
        assert_eq!(take_request(home), None);
        assert!(!withdraw_request(home, &r.id), "taken: nothing to withdraw");
        write_response(home, &r.id, &Ok("staked 10.00 HEMI (tx 0xab)".into()));
        assert_eq!(
            std::fs::read_to_string(response_path_in(home, &r.id)).unwrap(),
            "ok: staked 10.00 HEMI (tx 0xab)"
        );
        // Not taken: withdrawn by its own id only.
        write_request(home, &r).unwrap();
        assert!(!withdraw_request(home, "other-id"));
        assert!(withdraw_request(home, &r.id));
        assert!(!path.exists());
    }

    /// A request others could write is not acted on (unix: group/other bits).
    #[cfg(unix)]
    #[test]
    fn a_request_others_can_write_is_not_acted_on() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let r = req(H, unix_now());
        write_request(dir.path(), &r).unwrap();
        let path = stake_request_path_in(dir.path());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        match take_request(dir.path()) {
            Some(Taken::Unusable { id, why }) => {
                assert_eq!(id, Some(r.id));
                assert!(why.contains("not acted on"), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// `zkminer stake`'s side: it waits for the miner to take the request and prints the answer;
    /// a refusal is an error; a request nobody takes is withdrawn.
    #[test]
    fn the_cli_waits_for_the_answer_or_withdraws() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_path_buf();
        let r = req(10 * H, unix_now());
        let miner_home = home.clone();
        let miner = std::thread::spawn(move || loop {
            if let Some(Taken::Request(got)) = take_request(&miner_home) {
                write_response(
                    &miner_home,
                    &got.id,
                    &Err(StakeError::Refused("the wallet holds less".into())),
                );
                return got;
            }
            std::thread::sleep(Duration::from_millis(20));
        });
        let out = send_and_wait(&home, &r, || Ok(true)).unwrap_err();
        assert!(format!("{out:#}").contains("refused the request: the wallet holds less"));
        assert_eq!(miner.join().unwrap(), r);
        assert!(!response_path_in(&home, &r.id).exists(), "answer consumed");
        // The lock holder goes away without taking it: withdrawn.
        let gone = send_and_wait(&home, &req(H, unix_now()), || Ok(false));
        let gone = format!("{:#}", gone.unwrap_err());
        assert!(
            gone.contains("withdrawn") || gone.contains("did not answer"),
            "{gone}"
        );
        assert!(!stake_request_path_in(&home).exists());
    }
    /// A stake sent and not confirmed is answered `unknown:`, and `zkminer stake` says it may still
    /// land and to check `zkminer status`, not that it was refused.
    #[test]
    fn an_unconfirmed_stake_is_not_a_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_path_buf();
        let r = req(10 * H, unix_now());
        let miner_home = home.clone();
        let miner = std::thread::spawn(move || loop {
            if let Some(Taken::Request(got)) = take_request(&miner_home) {
                write_response(
                    &miner_home,
                    &got.id,
                    &Err(StakeError::Unknown(
                        "the stake was sent (tx 0xab) but its receipt was not seen".into(),
                    )),
                );
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        });
        let out = format!("{:#}", send_and_wait(&home, &r, || Ok(true)).unwrap_err());
        miner.join().unwrap();
        assert!(!out.contains("refused"), "{out}");
        assert!(
            out.contains("could not confirm") && out.contains("may still land"),
            "{out}"
        );
        assert!(out.contains("zkminer status"), "{out}");
    }

    /// Two answers written at once (a stake's, and the refusal of another request meanwhile) each
    /// reach their own request: no shared temp file to swap them through.
    #[test]
    fn concurrent_answers_do_not_swap() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_path_buf();
        let writers: Vec<_> = ["a-1", "b-2"]
            .into_iter()
            .map(|id| {
                let home = home.clone();
                std::thread::spawn(move || {
                    for n in 0..200 {
                        let answer = if id == "a-1" {
                            Ok(format!("{id} {n}"))
                        } else {
                            Err(StakeError::Refused(format!("{id} {n}")))
                        };
                        write_response(&home, id, &answer);
                        let got = std::fs::read_to_string(response_path_in(&home, id)).unwrap();
                        assert!(got.contains(id), "{id} read another's answer: {got}");
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(response_path_in(&home, "a-1")).unwrap(),
            "ok: a-1 199"
        );
        assert_eq!(
            std::fs::read_to_string(response_path_in(&home, "b-2")).unwrap(),
            "refused: b-2 199"
        );
        // No temp file left behind.
        let left: Vec<_> = std::fs::read_dir(&home)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }
    /// A stop that ends the miner with a stake being sent answers its request `unknown:` (with what
    /// to check), once; before anything was sent it is a refusal.
    #[test]
    fn a_stop_answers_the_request_whose_stake_is_under_way() {
        use zkminer_tui::state::{StakeActionView, StakeStage};
        let _g = ANSWERING_TESTS.lock().unwrap_or_else(|p| p.into_inner());
        answering().clear();
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let sending = StakeActionView {
            amount: 10 * H,
            origin: ORIGIN.into(),
            stage: StakeStage::Sending,
        };
        assert!(begin_answer("r-1"));
        answer_unfinished_in(home, &sending);
        let got = std::fs::read_to_string(response_path_in(home, "r-1")).unwrap();
        assert!(
            got.starts_with("unknown: ") && got.contains("allowance"),
            "{got}"
        );
        // Answered once: nothing attached now, and the request's own task writes nothing.
        std::fs::remove_file(response_path_in(home, "r-1")).unwrap();
        answer_unfinished_in(home, &sending);
        assert!(!response_path_in(home, "r-1").exists());
        assert!(!end_answer("r-1"));
        assert!(begin_answer("r-2"));
        answer_unfinished_in(
            home,
            &StakeActionView {
                stage: StakeStage::Waiting("x".into()),
                ..sending
            },
        );
        let got = std::fs::read_to_string(response_path_in(home, "r-2")).unwrap();
        assert!(
            got.starts_with("refused: ") && got.contains("nothing was sent"),
            "{got}"
        );
        assert!(!answer_pending());
    }

    /// One request at a time, keyed by its id: while one is not answered (its stake, or the
    /// read-backs after it) no other is taken, so none can drop the first's answer; a stop with
    /// another origin's stake in flight leaves the request to its own answer.
    #[test]
    fn a_request_is_not_answered_for_another() {
        use zkminer_tui::state::{StakeActionView, StakeStage};
        let _g = ANSWERING_TESTS.lock().unwrap_or_else(|p| p.into_inner());
        answering().clear();
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        assert!(begin_answer("a-1"));
        assert!(answer_pending());
        assert!(
            !begin_answer("b-2"),
            "a second request while the first is open"
        );
        // The Wallet tab's stake in flight at a stop: not the request's.
        answer_unfinished_in(
            home,
            &StakeActionView {
                amount: H,
                origin: "the Wallet tab".into(),
                stage: StakeStage::Sending,
            },
        );
        assert!(!response_path_in(home, "a-1").exists());
        assert!(answer_pending());
        // Its own task answers it, and only it.
        assert!(!end_answer("b-2"));
        assert!(end_answer("a-1"));
        assert!(!answer_pending());
        assert!(begin_answer("b-2"));
        assert!(end_answer("b-2"));
    }

    /// The tests above share the process's [`ANSWERING`]: one at a time.
    static ANSWERING_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());
}
