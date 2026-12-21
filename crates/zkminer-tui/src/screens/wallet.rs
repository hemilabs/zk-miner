use ratatui::{
    layout::{Constraint, Direction, Layout},
    style::Style,
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
    Frame,
};

use super::dashboard::{
    compute_daily_earning_rate, compute_success_rate, format_duration, format_rate,
    format_token_amount,
};
use crate::state::{MinerState, StakeStage};
use crate::theme;
use zkminer_chain::staking::fmt_hemi_ceil;

pub fn render(f: &mut Frame, area: ratatui::layout::Rect, state: &MinerState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(8), // Balances
            Constraint::Min(14),   // $HEMI Staking (merged)
            Constraint::Length(5), // Actions
        ])
        .split(area);

    // Balances
    let balance_text = vec![
        Line::from(vec![
            Span::styled("Address:      ", theme::dim()),
            Span::styled(&state.address, theme::identifier()),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled("ETH Balance:  ", theme::dim()),
            Span::styled(
                super::dashboard::format_eth_balance(state.eth_balance),
                theme::positive(),
            ),
        ]),
        Line::from(vec![
            Span::styled("HEMI Balance: ", theme::dim()),
            Span::styled(format_token_amount(state.hemi_balance), theme::positive()),
        ]),
    ];

    let balances = Paragraph::new(balance_text).block(
        Block::default()
            .title(Span::styled(" Wallet ", theme::title()))
            .borders(Borders::ALL)
            .border_style(theme::border())
            .border_type(theme::border_type()),
    );
    f.render_widget(balances, chunks[0]);

    // $HEMI Staking (merged staking + prover stats)
    let staking_text = if let Some(stake) = &state.stake_info {
        let now = chrono::Utc::now().timestamp() as u64;

        // Deposit block (contract stores block.number, not a timestamp).
        let age_str = if stake.deposit_block > 0 {
            format!("block {}", stake.deposit_block)
        } else {
            "N/A".to_string()
        };

        // Collateral utilization
        let stake_pct = if stake.total_staked > 0 {
            (stake.locked_collateral as f64 / stake.total_staked as f64 * 100.0) as u32
        } else {
            0
        };
        let bar_ratio = stake_pct as f64 / 100.0;
        let (bar_filled, bar_empty) = theme::progress_bar(bar_ratio, 24);
        let bar_color = theme::usage_color(stake_pct);

        // Unstake info
        let unstake_str = if stake.unstake_amount > 0 {
            let cooldown_left = if stake.unstake_request_time > 0 {
                let elapsed = now.saturating_sub(stake.unstake_request_time);
                let cooldown = 7 * 86400_u64; // 7 day cooldown
                if elapsed < cooldown {
                    format!(" ({})", format_duration(cooldown - elapsed))
                } else {
                    " (ready)".to_string()
                }
            } else {
                String::new()
            };
            format!(
                "{} $HEMI{}",
                format_token_amount(stake.unstake_amount),
                cooldown_left
            )
        } else {
            "None".to_string()
        };

        // Performance stats
        let (success_lines, earned_line, rate_line) = if let Some(stats) = &state.prover_stats {
            let (rate, _total) = compute_success_rate(stats);
            let rate_pct = rate * 100.0;
            let rate_style = if rate >= 0.95 {
                theme::positive()
            } else if rate >= 0.80 {
                theme::warning()
            } else {
                theme::error()
            };

            let daily_wei = compute_daily_earning_rate(stats);

            let since_str = if stats.first_fulfillment_at > 0 {
                let dt = chrono::DateTime::from_timestamp(stats.first_fulfillment_at as i64, 0)
                    .map(|d| d.format("%Y-%m-%d").to_string())
                    .unwrap_or_else(|| "N/A".to_string());
                format!("Since: {}", dt)
            } else {
                String::new()
            };

            let finished = stats.jobs_fulfilled + stats.jobs_slashed + stats.jobs_released;
            (
                Line::from(vec![
                    Span::styled("Success Rate:     ", theme::dim()),
                    Span::styled(
                        format_rate(rate_pct, finished),
                        if finished == 0 {
                            theme::dim()
                        } else {
                            rate_style
                        },
                    ),
                    Span::styled(format!("  F:{}", stats.jobs_fulfilled), theme::positive()),
                    Span::styled(format!("  S:{}", stats.jobs_slashed), theme::error()),
                    Span::styled(format!("  R:{}", stats.jobs_released), theme::warning()),
                ]),
                Line::from(vec![
                    Span::styled("Total Earned:     ", theme::dim()),
                    Span::styled(
                        format!("{} $HEMI", format_token_amount(stats.total_earned)),
                        theme::metric(),
                    ),
                    Span::styled("  (all time, on chain, gross)", theme::dim()),
                ]),
                Line::from(vec![
                    Span::styled("Earning Rate:     ", theme::dim()),
                    Span::styled(
                        format!("~{} $HEMI/day", format_token_amount(daily_wei)),
                        theme::identifier(),
                    ),
                    Span::styled(format!("         {}", since_str), theme::dim()),
                ]),
            )
        } else {
            (
                Line::from(Span::styled(
                    super::dashboard::no_data_text(state, "performance"),
                    theme::placeholder(),
                )),
                Line::from(""),
                Line::from(""),
            )
        };

        vec![
            Line::from(vec![
                Span::styled("Staked:           ", theme::dim()),
                Span::styled(
                    format!("{} $HEMI", format_token_amount(stake.total_staked)),
                    theme::metric(),
                ),
                Span::styled(format!("     Deposit: {}", age_str), theme::dim()),
            ]),
            Line::from(vec![
                Span::styled("Collateral:       ", theme::dim()),
                Span::styled(bar_filled, Style::default().fg(bar_color)),
                Span::styled(bar_empty, theme::dim()),
                Span::styled(
                    format!(" {}% utilized", stake_pct),
                    Style::default().fg(bar_color),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Locked:         ", theme::dim()),
                Span::styled(
                    format!("{} $HEMI", format_token_amount(stake.locked_collateral)),
                    theme::accent(),
                ),
                Span::styled(
                    format!("  (backing {} active jobs)", state.active_jobs.len()),
                    theme::dim(),
                ),
            ]),
            Line::from(vec![
                Span::styled("  Free collateral:", theme::dim()),
                Span::styled(
                    format!(" {} $HEMI", format_token_amount(stake.available_collateral)),
                    theme::positive(),
                ),
                Span::styled("  (what new claims can lock)", theme::dim()),
            ]),
            Line::from(vec![
                Span::styled("Unstake Pending:  ", theme::dim()),
                Span::raw(unstake_str),
            ]),
            Line::from(vec![
                Span::styled("─── ", theme::separator()),
                Span::styled("Performance", theme::dim()),
                Span::styled(" ───", theme::separator()),
            ]),
            success_lines,
            earned_line,
            rate_line,
            super::dashboard::session_net_line("This session:    ", state),
            session_detail_line(state),
        ]
    } else {
        vec![Line::from(Span::styled(
            super::dashboard::no_data_text(state, "staking info"),
            theme::placeholder(),
        ))]
    };

    let staking = Paragraph::new(staking_text).block(
        Block::default()
            .title(Span::styled(" $HEMI Staking ", theme::title()))
            .borders(Borders::ALL)
            .border_style(theme::border())
            .border_type(theme::border_type()),
    );
    f.render_widget(staking, chunks[1]);

    let actions = Paragraph::new(action_lines(state))
        .wrap(ratatui::widgets::Wrap { trim: true })
        .block(
            Block::default()
                .title(Span::styled(" Actions ", theme::title()))
                .borders(Borders::ALL)
                .border_style(theme::border())
                .border_type(theme::border_type()),
        );
    f.render_widget(actions, chunks[2]);
}

/// What this session's figure is made of: payouts, penalties, slashed collateral.
fn session_detail_line(state: &MinerState) -> Line<'static> {
    let m = &state.session_money;
    let mut text = format!(
        "  earned {} − penalties {} − slashed {} (F:{} R:{} S:{})",
        format_token_amount(m.earned),
        format_token_amount(m.penalties),
        format_token_amount(m.slashed_collateral),
        m.fulfilled,
        m.released,
        m.slashed
    );
    if m.payouts_unknown > 0 {
        text.push_str(&format!(
            "; {} payout(s) not read here count 0",
            m.payouts_unknown
        ));
    }
    Line::from(Span::styled(text, theme::dim()))
}

/// The Actions box: `[s] stake <amount>` and why that amount, the stake under way, or the last
/// stake's outcome / the confirmation asked for.
pub(crate) fn action_lines(state: &MinerState) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if let Some(a) = &state.stake_action {
        let what = match &a.stage {
            StakeStage::Waiting(why) => {
                format!("waiting: {why}; it is sent once no fulfil or release is being sent")
            }
            StakeStage::Sending => "approving (if needed) and staking...".to_string(),
            StakeStage::Pending(tx) => format!(
                "sent (tx {tx:#x}), its receipt not seen yet: it may still land; no other stake \
                 until it is known"
            ),
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("Staking {} HEMI ({}): ", fmt_hemi_ceil(a.amount), a.origin),
                theme::accent(),
            ),
            Span::styled(what, theme::warning()),
        ]));
    } else if let Some(offer) = state.stake_suggestion() {
        lines.push(Line::from(vec![
            Span::styled("[s] ", theme::accent()),
            Span::styled(
                format!("stake {} HEMI", fmt_hemi_ceil(offer.amount)),
                theme::bold(),
            ),
            Span::styled(format!("  ({})", offer.why), theme::dim()),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            "No stake to offer yet (the stake or the deployment's floor has not been read).              `zkminer stake <amount>` stakes any amount.",
            theme::dim(),
        )));
    }
    if let Some(note) = &state.wallet_stake_note {
        let style = if state.wallet_stake_armed.is_some() {
            theme::warning()
        } else {
            Style::default().fg(theme::text())
        };
        lines.push(Line::from(Span::styled(note.clone(), style)));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::StakeActionView;
    use zkminer_chain::staking::StakeInfo;

    const H: u128 = 1_000_000_000_000_000_000;

    fn text(lines: &[Line]) -> String {
        lines
            .iter()
            .flat_map(|l| l.spans.iter().map(|s| s.content.to_string()))
            .collect::<Vec<_>>()
            .join("")
    }

    /// The Actions box offers the stake for one more job, then says what a stake under way does.
    #[test]
    fn the_actions_box_offers_the_stake_and_shows_it_under_way() {
        let mut s = MinerState {
            stake_info: Some(StakeInfo {
                total_staked: 100 * H,
                locked_collateral: 0,
                available_collateral: 100 * H,
                unstake_amount: 0,
                unstake_request_time: 0,
                deposit_block: 1,
                read_block: None,
            }),
            stake_ladder: vec![100 * H, 400 * H],
            ..Default::default()
        };
        let t = text(&action_lines(&s));
        assert!(t.contains("[s] stake 300.00 HEMI"), "{t}");
        assert!(t.contains("one more job at once"), "{t}");
        s.stake_action = Some(StakeActionView {
            amount: 300 * H,
            origin: "`zkminer stake`".into(),
            stage: StakeStage::Waiting("job 0x11111111 is sending its fulfil".into()),
        });
        let t = text(&action_lines(&s));
        assert!(t.contains("Staking 300.00 HEMI (`zkminer stake`)"), "{t}");
        assert!(t.contains("sending its fulfil"), "{t}");
    }
}
