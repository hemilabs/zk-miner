//! First-run setup wizard screen.
//!
//! Guides new users through: wallet check -> HEMI tokens -> stake -> ready.
//! Shown automatically when the miner detects it is not ready to prove.
//! Can be dismissed with Esc (experienced users) or skipped entirely if already set up.

use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

use super::dashboard::format_token_amount;
use crate::state::{MinerState, SetupStatus, MIN_STAKE_WEI};
use crate::theme;
use zkminer_chain::staking::fmt_hemi_ceil;

/// Step indices in the setup wizard.
const STEP_WALLET: usize = 0;
const STEP_TOKENS: usize = 1;
const STEP_STAKE: usize = 2;
const STEP_READY: usize = 3;
const TOTAL_STEPS: usize = 4;

/// Render the setup wizard screen.
pub fn render(f: &mut Frame, area: Rect, state: &MinerState) {
    let _setup = &state.setup_status;

    let outer_block = Block::default()
        .title(Span::styled(" Setup Wizard ", theme::title()))
        .borders(Borders::ALL)
        .border_style(theme::border())
        .border_type(theme::border_type());

    let inner = outer_block.inner(area);
    f.render_widget(outer_block, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Header
            Constraint::Length(1), // Spacer
            Constraint::Min(16),   // Steps
            Constraint::Length(1), // Spacer
            Constraint::Length(3), // Action bar / status
        ])
        .split(inner);

    // --- Header ---
    render_header(f, chunks[0], state);

    // --- Steps ---
    render_steps(f, chunks[2], state);

    // --- Action bar ---
    render_action_bar(f, chunks[4], state);
}

fn render_header(f: &mut Frame, area: Rect, state: &MinerState) {
    let network = if state.setup_status.is_testnet {
        "Hemi Testnet"
    } else {
        "Hemi Mainnet"
    };

    let lines = vec![
        Line::from(vec![
            Span::styled("Welcome to ", theme::dim()),
            Span::styled("zkminer", theme::bold()),
            Span::styled(format!(" | {network}"), theme::identifier()),
        ]),
        Line::from(Span::styled(
            "Complete the steps below to start proving. Press Esc to skip.",
            theme::dim(),
        )),
    ];

    f.render_widget(Paragraph::new(lines), area);
}

fn render_steps(f: &mut Frame, area: Rect, state: &MinerState) {
    let setup = &state.setup_status;

    let step_height = 3_u16;
    let constraints: Vec<Constraint> = (0..TOTAL_STEPS)
        .map(|_| Constraint::Length(step_height))
        .collect();
    let step_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    // Step 1: Wallet check
    render_step(
        f,
        step_chunks[STEP_WALLET],
        STEP_WALLET,
        setup,
        "Check Wallet",
        &wallet_description(state),
        setup.checked,
    );

    // Step 2: HEMI tokens
    render_step(
        f,
        step_chunks[STEP_TOKENS],
        STEP_TOKENS,
        setup,
        "HEMI Tokens",
        &tokens_description(state),
        setup.has_hemi,
    );

    // Step 3: Stake
    render_step(
        f,
        step_chunks[STEP_STAKE],
        STEP_STAKE,
        setup,
        "Stake HEMI",
        &stake_description(state),
        setup.has_stake,
    );

    // Step 4: Ready
    render_step(
        f,
        step_chunks[STEP_READY],
        STEP_READY,
        setup,
        "Ready!",
        &ready_description(state),
        setup.is_ready(),
    );
}

fn render_step(
    f: &mut Frame,
    area: Rect,
    step_index: usize,
    setup: &SetupStatus,
    title: &str,
    description: &[Line],
    complete: bool,
) {
    let is_selected = setup.selected_step == step_index;

    let icon = if complete {
        Span::styled(" [x] ", theme::positive())
    } else if is_selected {
        Span::styled(" [>] ", theme::accent())
    } else {
        Span::styled(" [ ] ", theme::dim())
    };

    let title_style = if complete {
        theme::positive()
    } else if is_selected {
        theme::bold()
    } else {
        theme::dim()
    };

    let block = Block::default()
        .borders(Borders::LEFT)
        .border_style(if is_selected {
            theme::accent()
        } else {
            theme::border()
        });

    let mut lines = vec![Line::from(vec![icon, Span::styled(title, title_style)])];
    lines.extend(description.iter().cloned());

    let paragraph = Paragraph::new(lines).block(block);
    f.render_widget(paragraph, area);
}

fn wallet_description(state: &MinerState) -> Vec<Line<'static>> {
    let setup = &state.setup_status;
    if !setup.checked {
        return vec![Line::from(Span::styled(
            "      Connecting to chain...",
            theme::placeholder(),
        ))];
    }

    let addr_display = if state.address.len() > 10 {
        format!(
            "{}...{}",
            &state.address[..6],
            &state.address[state.address.len() - 4..]
        )
    } else if state.address.is_empty() {
        "N/A".to_string()
    } else {
        state.address.clone()
    };

    let eth_str = super::dashboard::format_eth_balance(state.eth_balance);
    let eth_style = if setup.has_gas {
        theme::positive()
    } else {
        theme::error()
    };
    // What the miner's claim gate wants (one claim and its fulfil at today's fees), once known.
    let gas_note = match (setup.has_gas, state.gas_need) {
        (true, _) => String::new(),
        (false, Some(need)) => format!(
            " (need {} for gas: one claim and its fulfil)",
            zkminer_chain::gas::fmt_eth(need, true)
        ),
        (false, None) => " (need ETH for gas fees)".to_string(),
    };

    vec![Line::from(vec![
        Span::styled("      ", theme::dim()),
        Span::styled(addr_display, theme::identifier()),
        Span::styled("  ETH: ", theme::dim()),
        Span::styled(eth_str, eth_style),
        Span::styled(gas_note, theme::error()),
    ])]
}

fn tokens_description(state: &MinerState) -> Vec<Line<'static>> {
    let setup = &state.setup_status;
    if !setup.checked {
        return vec![Line::from(Span::styled(
            "      Waiting...",
            theme::placeholder(),
        ))];
    }

    let balance_str = format_token_amount(state.hemi_balance);
    let balance_style = if setup.has_hemi {
        theme::positive()
    } else {
        theme::warning()
    };

    let spans = vec![
        Span::styled("      Balance: ", theme::dim()),
        Span::styled(format!("{balance_str} $HEMI"), balance_style),
    ];

    if setup.has_hemi {
        return vec![Line::from(spans)];
    }
    // The 743111 tHEMI's `mint` is owner-only (a prover's call reverts), so the wizard cannot mint
    // it: the operator asks for it, and the full address is shown so it can be copied.
    let address = if state.address.is_empty() {
        "your address".to_string()
    } else {
        state.address.clone()
    };
    let ask = if setup.is_testnet {
        "      tHEMI is minted by the HemiProve team: send them "
    } else {
        "      Transfer HEMI to "
    };
    vec![
        Line::from(spans),
        Line::from(vec![
            Span::styled(ask, theme::dim()),
            Span::styled(address, theme::identifier()),
        ]),
    ]
}

fn stake_description(state: &MinerState) -> Vec<Line<'static>> {
    let setup = &state.setup_status;
    if !setup.checked {
        return vec![Line::from(Span::styled(
            "      Waiting...",
            theme::placeholder(),
        ))];
    }

    let staked = state
        .stake_info
        .as_ref()
        .map(|s| s.total_staked)
        .unwrap_or(0);
    let staked_str = format_token_amount(staked);
    let staked_style = if setup.has_stake {
        theme::positive()
    } else {
        theme::warning()
    };
    // The rig's figure once the miner has worked it out (its GPU slots, at the deployment's floor),
    // else the minimum one job needs.
    let need = match state.stake_target {
        Some(t) if t.slots > 1 => format!(
            " ({} GPUs: {} lets each hold a job at once; one job needs {})",
            t.slots,
            fmt_hemi_ceil(t.total),
            fmt_hemi_ceil(t.one)
        ),
        Some(t) => format!(" (one GPU: {})", fmt_hemi_ceil(t.total)),
        None => format!(" (min: {})", format_token_amount(MIN_STAKE_WEI)),
    };

    let mut lines = vec![Line::from(vec![
        Span::styled("      Staked: ", theme::dim()),
        Span::styled(format!("{staked_str} $HEMI"), staked_style),
        Span::styled(need, theme::dim()),
    ])];

    if !setup.has_stake && setup.has_hemi {
        lines.push(Line::from(vec![
            Span::styled("      Press ", theme::dim()),
            Span::styled("[s]", theme::accent()),
            Span::styled(
                format!(
                    " to approve + stake {} HEMI",
                    fmt_hemi_ceil(offered_stake(state))
                ),
                theme::dim(),
            ),
        ]));
    }

    lines
}

/// What the wizard's `s` stakes (wei): what takes the stake up to this rig's figure
/// ([`MinerState::stake_target`]), or the minimum before the miner has worked that out.
pub fn offered_stake(state: &MinerState) -> u128 {
    let staked = state.stake_info.as_ref().map_or(0, |s| s.total_staked);
    match state.stake_target.map(|t| t.to_add(staked)) {
        Some(more) if more > 0 => more,
        _ => MIN_STAKE_WEI,
    }
}

fn ready_description(state: &MinerState) -> Vec<Line<'static>> {
    let setup = &state.setup_status;
    if setup.is_ready() {
        vec![Line::from(vec![
            Span::styled("      ", theme::dim()),
            Span::styled("Press ", theme::dim()),
            Span::styled("[Enter]", theme::accent()),
            Span::styled(" to start proving!", theme::dim()),
        ])]
    } else {
        vec![Line::from(Span::styled(
            "      Complete the steps above",
            theme::placeholder(),
        ))]
    }
}

fn render_action_bar(f: &mut Frame, area: Rect, state: &MinerState) {
    let setup = &state.setup_status;

    let mut spans: Vec<Span> = Vec::new();

    // Show pending action or error
    if let Some(action) = &setup.pending_action {
        spans.push(Span::styled(format!(" {action} "), theme::warning()));
    } else if let Some(err) = &setup.last_error {
        spans.push(Span::styled(format!(" Error: {err} "), theme::error()));
    } else {
        // Keybind hints
        if setup.has_hemi && !setup.has_stake {
            spans.extend(theme::status_keybind("s", ":stake  "));
        }
        if setup.is_ready() {
            spans.extend(theme::status_keybind("Enter", ":start  "));
        }
        spans.extend(theme::status_keybind("Esc", ":skip  "));
        spans.extend(theme::status_keybind("4", ":wallet  "));
    }

    let paragraph = Paragraph::new(Line::from(spans));
    f.render_widget(paragraph, area);
}

/// Returns the setup action (if any) for a key press on the Setup screen.
/// This is called from `handle_key` in app.rs.
pub enum SetupAction {
    None,
    /// Dismiss the wizard and go to Dashboard.
    Dismiss,
    /// Approve + stake HEMI.
    ApproveAndStake,
    /// Navigate up in steps.
    NavigateUp,
    /// Navigate down in steps.
    NavigateDown,
}

/// Handle a key press on the setup screen.
pub fn handle_setup_key(state: &mut MinerState, key: crossterm::event::KeyCode) -> SetupAction {
    // Staking takes two presses of `s`: any other key in between disarms it.
    let armed = std::mem::take(&mut state.setup_status.stake_armed);
    match key {
        crossterm::event::KeyCode::Esc => {
            state.setup_status.dismissed = true;
            SetupAction::Dismiss
        }
        crossterm::event::KeyCode::Enter => {
            if state.setup_status.is_ready() {
                state.setup_status.dismissed = true;
                SetupAction::Dismiss
            } else {
                SetupAction::None
            }
        }
        crossterm::event::KeyCode::Char('s') | crossterm::event::KeyCode::Char('S') => {
            if state.setup_status.has_hemi
                && !state.setup_status.has_stake
                && state.setup_status.pending_action.is_none()
                && !armed
            {
                let amount = offered_stake(state);
                state.setup_status.stake_armed = true;
                state.setup_status.stake_offered = Some(amount);
                state.setup_status.last_error = Some(format!(
                    "Press s again to approve and stake {} HEMI. Staked HEMI comes back only 7 \
                     days after an unstake (`zkminer unstake`).",
                    fmt_hemi_ceil(amount)
                ));
                SetupAction::None
            } else if state.setup_status.has_hemi
                && !state.setup_status.has_stake
                && state.setup_status.pending_action.is_none()
            {
                state.setup_status.pending_action = Some("Approving + staking HEMI...".to_string());
                state.setup_status.last_error = None;
                SetupAction::ApproveAndStake
            } else {
                SetupAction::None
            }
        }
        crossterm::event::KeyCode::Up | crossterm::event::KeyCode::Char('k') => {
            state.setup_status.selected_step = state.setup_status.selected_step.saturating_sub(1);
            SetupAction::NavigateUp
        }
        crossterm::event::KeyCode::Down | crossterm::event::KeyCode::Char('j') => {
            state.setup_status.selected_step =
                (state.setup_status.selected_step + 1).min(TOTAL_STEPS - 1);
            SetupAction::NavigateDown
        }
        _ => SetupAction::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::KeyCode;

    fn text(lines: &[Line]) -> String {
        lines
            .iter()
            .flat_map(|l| l.spans.iter().map(|s| s.content.to_string()))
            .collect()
    }

    /// The testnet tHEMI is owner-minted, so the wizard offers no mint: `m` does nothing, and the
    /// tokens step says who mints it and shows the whole address to send them.
    #[test]
    fn testnet_tokens_step_asks_the_team_instead_of_minting() {
        let mut state = MinerState {
            address: "0x1111111111111111111111111111111111111111".to_string(),
            ..MinerState::default()
        };
        state.setup_status.checked = true;
        state.setup_status.is_testnet = true;
        let shown = text(&tokens_description(&state));
        assert!(
            shown.contains("tHEMI is minted by the HemiProve team: send them"),
            "{shown}"
        );
        assert!(shown.contains(&state.address), "{shown}");
        assert!(!shown.contains("[m]"), "{shown}");
        assert!(matches!(
            handle_setup_key(&mut state, KeyCode::Char('m')),
            SetupAction::None
        ));
        assert_eq!(state.setup_status.pending_action, None);
    }

    /// H21: the wizard offers the stake this rig's GPU slots need (less what is staked), names it on
    /// the first press, and the second press stakes that same figure; before the miner has worked
    /// it out, the minimum.
    #[test]
    fn the_wizard_offers_the_stake_for_the_detected_gpus() {
        const H: u128 = 1_000_000_000_000_000_000;
        let mut state = MinerState::default();
        state.setup_status.checked = true;
        state.setup_status.has_hemi = true;
        assert_eq!(offered_stake(&state), MIN_STAKE_WEI);
        state.stake_target = Some(crate::state::StakeTarget {
            slots: 2,
            total: 400 * H,
            one: 100 * H,
        });
        assert_eq!(offered_stake(&state), 400 * H);
        let shown = text(&stake_description(&state));
        assert!(
            shown.contains("2 GPUs: 400.00") && shown.contains("stake 400.00 HEMI"),
            "{shown}"
        );
        // Two presses: the first names the amount, the second stakes it.
        assert!(matches!(
            handle_setup_key(&mut state, KeyCode::Char('s')),
            SetupAction::None
        ));
        assert!(state
            .setup_status
            .last_error
            .as_deref()
            .is_some_and(|m| m.contains("stake 400.00 HEMI")));
        assert_eq!(state.setup_status.stake_offered, Some(400 * H));
        assert!(matches!(
            handle_setup_key(&mut state, KeyCode::Char('s')),
            SetupAction::ApproveAndStake
        ));
        assert_eq!(state.setup_status.stake_offered, Some(400 * H));
        // Part of it staked already: only the rest.
        state.stake_info = Some(zkminer_chain::staking::StakeInfo {
            total_staked: 50 * H,
            locked_collateral: 0,
            available_collateral: 50 * H,
            unstake_amount: 0,
            unstake_request_time: 0,
            deposit_block: 1,
            read_block: None,
        });
        assert_eq!(offered_stake(&state), 350 * H);
    }

    /// There is no staking-age step: gas, HEMI and a stake of the minimum make the miner ready.
    #[test]
    fn ready_needs_no_staking_age() {
        let mut setup = SetupStatus::default();
        let stake = zkminer_chain::staking::StakeInfo {
            total_staked: MIN_STAKE_WEI,
            locked_collateral: 0,
            available_collateral: MIN_STAKE_WEI,
            unstake_amount: 0,
            unstake_request_time: 0,
            deposit_block: 1,
            read_block: None,
        };
        setup.refresh_from_balances(Some(1), None, 1, Some(&stake));
        assert!(setup.is_ready());
        setup.refresh_from_balances(Some(1), None, 1, None);
        assert!(!setup.is_ready());
    }

    /// H22: the wizard's gas check is the miner's gas need, not "any ETH"; a balance not read yet is
    /// not a check (and not an empty wallet either).
    #[test]
    fn has_gas_means_enough_for_one_claim_and_its_fulfil() {
        let mut setup = SetupStatus::default();
        setup.refresh_from_balances(None, Some(10), 1, None);
        assert!(!setup.checked && !setup.has_gas, "not read yet");
        setup.refresh_from_balances(Some(9), Some(10), 1, None);
        assert!(setup.checked && !setup.has_gas, "under the need");
        setup.refresh_from_balances(Some(10), Some(10), 1, None);
        assert!(setup.has_gas);
        // Before the miner has published a need: any ETH, as before.
        setup.refresh_from_balances(Some(1), None, 1, None);
        assert!(setup.has_gas);
        setup.refresh_from_balances(Some(0), None, 1, None);
        assert!(!setup.has_gas);
        let state = MinerState {
            eth_balance: Some(9),
            gas_need: Some(41_200_000_000_000_000),
            setup_status: setup,
            ..MinerState::default()
        };
        let shown = text(&wallet_description(&state));
        assert!(shown.contains("need 0.0412 ETH for gas"), "{shown}");
        assert_eq!(super::super::dashboard::format_eth_balance(None), "—");
    }
}
