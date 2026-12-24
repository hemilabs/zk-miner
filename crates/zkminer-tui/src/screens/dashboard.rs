use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Block, Borders, Cell, List, ListItem, Paragraph, Row, Table},
    Frame,
};

use zkminer_chain::staking::ProverStatistics;
use zkminer_prover::engine::{backend_sources, BackendSource};

use crate::hardware::{fmt_bytes, GpuInfo, GpuVendor};
use crate::state::{LogLevel, MinerJobStatus, MinerState, TrackedJob};
use crate::theme;

pub fn render(f: &mut Frame, area: Rect, state: &MinerState) {
    let gpu_count = state.hardware.gpus.len();
    let gpu_ideal = if gpu_count > 0 {
        gpu_count as u16 + 3
    } else {
        3
    };

    // Show a readiness banner if setup is incomplete (but only after checks are done
    // and the user has dismissed the setup wizard or it wasn't shown).
    let show_banner = state.setup_status.checked && !state.setup_status.is_ready();
    let banner_height = if show_banner { 1 } else { 0 };

    // GPUs get priority: use Min so they're never clipped before other panels.
    // Lower panels shrink first when the terminal is short.
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(banner_height), // Readiness banner (0 if ready)
            Constraint::Length(1),             // Claims line: what the miner is doing and why
            Constraint::Length(3),             // CPU + ZK Engines (compact, never shrink)
            Constraint::Min(gpu_ideal),        // GPUs (protected — shrinks last)
            Constraint::Max(8),                // Wallet & Staking + Performance (shrinks first)
            Constraint::Length(0),             // Active jobs (hidden when tight)
            Constraint::Max(6),                // Recent activity (shrinks early)
        ])
        .split(area);

    // --- Readiness banner ---
    if show_banner {
        render_readiness_banner(f, chunks[0], state);
    }
    render_claims_line(f, chunks[1], state);
    let chunks = &chunks[1..];

    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(40), Constraint::Length(32)])
        .split(chunks[1]);
    render_hardware(f, top_cols[0], state);
    render_zk_engines(f, top_cols[1], state);
    render_gpu(f, chunks[2], state);

    let staking_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[3]);
    render_wallet_staking(f, staking_cols[0], state);
    render_performance(f, staking_cols[1], state);

    render_active_jobs(f, chunks[4], state);
    render_activity(f, chunks[5], state);
}

// ---------------------------------------------------------------------------
// Readiness banner
// ---------------------------------------------------------------------------

fn render_readiness_banner(f: &mut Frame, area: Rect, state: &MinerState) {
    let reason = state
        .setup_status
        .blocking_reason()
        .unwrap_or_else(|| "Not ready".to_string());

    let line = Line::from(
        vec![
            Span::styled(
                " NOT READY ",
                Style::default()
                    .fg(theme::base())
                    .bg(theme::yellow())
                    .add_modifier(ratatui::style::Modifier::BOLD),
            ),
            Span::styled(format!(" {reason} ",), theme::warning()),
            Span::styled("  ", theme::dim()),
        ]
        .into_iter()
        .chain(readiness_remedy(&state.setup_status))
        .collect::<Vec<_>>(),
    );

    let paragraph = Paragraph::new(line).style(Style::default().bg(theme::base()));
    f.render_widget(paragraph, area);
}

/// What the NOT READY banner tells the operator to press: the Wallet tab's `[s]` stakes; gas and
/// HEMI come from outside, to the address the Wallet tab shows in full.
fn readiness_remedy(setup: &crate::state::SetupStatus) -> Vec<Span<'static>> {
    let (key, what) = if setup.checked && setup.has_gas && setup.has_hemi && !setup.has_stake {
        ("4 then s", ": stake from the Wallet tab")
    } else {
        ("4", ":wallet shows the address to fund")
    };
    vec![
        Span::styled("Press ", theme::dim()),
        Span::styled(key, theme::accent()),
        Span::styled(what, theme::dim()),
    ]
}

/// One line under the banner saying what the brain's last pass did with the open work: claimed some,
/// held every claim (and why), or declined each job (and why). See `ClaimOutlook`.
fn render_claims_line(f: &mut Frame, area: Rect, state: &MinerState) {
    let outlook = &state.claim_outlook;
    let (badge, badge_bg) = if outlook.held.is_some() {
        (" HELD ", theme::yellow())
    } else if outlook.claimed > 0 {
        (" CLAIMING ", theme::green())
    } else if outlook.declined.is_empty() {
        (" WAITING ", theme::blue())
    } else {
        (" DECLINING ", theme::blue())
    };
    let mut spans = vec![
        Span::styled(
            badge,
            Style::default()
                .fg(theme::base())
                .bg(badge_bg)
                .add_modifier(ratatui::style::Modifier::BOLD),
        ),
        Span::styled(format!(" {}", outlook.summary()), theme::dim()),
    ];
    if !outlook.declined.is_empty() && outlook.held.is_none() {
        spans.push(Span::styled("  2", theme::accent()));
        spans.push(Span::styled(":jobs for each job's reason", theme::dim()));
    }
    let paragraph = Paragraph::new(Line::from(spans)).style(Style::default().bg(theme::base()));
    f.render_widget(paragraph, area);
}

// ---------------------------------------------------------------------------
// Hardware panel
// ---------------------------------------------------------------------------

fn render_hardware(f: &mut Frame, area: Rect, state: &MinerState) {
    let hw = &state.hardware;
    let cpu = &hw.cpu;
    let mem = &hw.memory;

    let mut lines: Vec<Line> = Vec::new();

    let cpu_usage_color = theme::usage_color(cpu.usage_percent as u32);

    let mem_pct = if mem.total_bytes > 0 {
        (mem.used_bytes as f64 / mem.total_bytes as f64 * 100.0) as u32
    } else {
        0
    };

    let is_amd = cpu.model.starts_with("R5 ")
        || cpu.model.starts_with("R7 ")
        || cpu.model.starts_with("R9 ")
        || cpu.model.starts_with("TR ")
        || cpu.model.starts_with("EPYC ")
        || cpu.model.contains("AMD");
    let is_intel = cpu.model.starts_with("Xeon ")
        || cpu.model.starts_with("i3-")
        || cpu.model.starts_with("i5-")
        || cpu.model.starts_with("i7-")
        || cpu.model.starts_with("i9-")
        || cpu.model.contains("Intel");

    let mut cpu_spans: Vec<Span> = Vec::new();
    if is_amd {
        cpu_spans.push(Span::styled(
            "  AMD ",
            Style::default()
                .fg(theme::base())
                .bg(theme::amd_red())
                .add_modifier(ratatui::style::Modifier::BOLD),
        ));
        cpu_spans.push(Span::raw(" "));
    } else if is_intel {
        cpu_spans.push(Span::styled(
            " INTC ",
            Style::default()
                .fg(theme::base())
                .bg(theme::intel_blue())
                .add_modifier(ratatui::style::Modifier::BOLD),
        ));
        cpu_spans.push(Span::raw(" "));
    }
    cpu_spans.extend(vec![
        Span::styled(&cpu.model, theme::bold()),
        if cpu.freq_mhz > 0 {
            Span::styled(format!(" {}MHz", cpu.freq_mhz), theme::dim())
        } else {
            Span::raw("")
        },
        Span::styled(" | ", theme::separator()),
        Span::styled(
            format!("{:4.1}%", cpu.usage_percent),
            Style::default().fg(cpu_usage_color),
        ),
        Span::styled(" | ", theme::separator()),
        Span::styled(
            format!(
                "{}/{}",
                fmt_bytes(mem.used_bytes),
                fmt_bytes(mem.total_bytes)
            ),
            Style::default().fg(theme::usage_color(mem_pct)),
        ),
    ]);
    // No MzkOP/s here: the CPU proves nothing, and the score is the cards' (GPU table).
    lines.push(Line::from(cpu_spans));

    let block = Block::default()
        .title(Span::styled(" CPU ", theme::title()))
        .borders(Borders::ALL)
        .border_style(theme::border())
        .border_type(theme::border_type());

    let paragraph = Paragraph::new(lines).block(block);
    f.render_widget(paragraph, area);
}

fn render_zk_engines(f: &mut Frame, area: Rect, state: &MinerState) {
    let sources = backend_sources();
    let all_engines: &[(&str, &str, ratatui::style::Color)] = &[
        ("risc0", " RISC0 ", theme::risc0_purple()),
        ("sp1", "  SP1  ", theme::sp1_orange()),
        ("openvm", " OpenVM ", theme::openvm_cyan()),
    ];

    let mut spans: Vec<Span> = Vec::new();
    for (i, (key, label, color)) in all_engines.iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw(" "));
        }
        let source = sources.iter().find(|(name, _)| name == key);
        let runtime_disabled = state.runtime_settings.disabled_backends.contains(*key);

        match source {
            None => {
                // Not available — greyed out + strikethrough
                spans.push(Span::styled(
                    *label,
                    Style::default()
                        .fg(theme::overlay())
                        .add_modifier(ratatui::style::Modifier::CROSSED_OUT),
                ));
            }
            Some((_, BackendSource::Simulated)) => {
                // Simulated only — dim badge with (sim) suffix
                spans.push(Span::styled(*label, Style::default().fg(theme::overlay())));
                spans.push(Span::styled("(sim)", Style::default().fg(theme::overlay())));
            }
            Some((_, _source)) if runtime_disabled => {
                // Available but user-disabled — brand color text, strikethrough
                spans.push(Span::styled(
                    *label,
                    Style::default()
                        .fg(*color)
                        .add_modifier(ratatui::style::Modifier::CROSSED_OUT),
                ));
            }
            Some((_, _source)) => {
                // Check health from worker_status
                let worker_healthy = state
                    .worker_status
                    .iter()
                    .find(|w| w.backend == *key)
                    .map(|w| w.healthy)
                    .unwrap_or(true); // Assume healthy if no worker_status entry

                if worker_healthy {
                    // Active + healthy — solid brand-colored badge
                    spans.push(Span::styled(
                        *label,
                        Style::default()
                            .fg(theme::base())
                            .bg(*color)
                            .add_modifier(ratatui::style::Modifier::BOLD),
                    ));
                } else {
                    // Available but degraded — brand color badge + warning
                    spans.push(Span::styled(
                        *label,
                        Style::default().fg(*color).bg(theme::base()),
                    ));
                    spans.push(Span::styled("!", Style::default().fg(theme::yellow())));
                }
            }
        }
    }

    let block = Block::default()
        .title(Span::styled(" ZK Engines ", theme::title()))
        .borders(Borders::ALL)
        .border_style(theme::border())
        .border_type(theme::border_type());

    let paragraph = Paragraph::new(Line::from(spans)).block(block);
    f.render_widget(paragraph, area);
}

fn render_gpu(f: &mut Frame, area: Rect, state: &MinerState) {
    let hw = &state.hardware;
    let gpu_count = hw.gpus.len();

    // Inner height = area minus 2 border rows minus 1 header row
    let inner_data_rows = area.height.saturating_sub(3) as usize;
    let hidden = gpu_count.saturating_sub(inner_data_rows);

    let title = if hidden > 0 {
        format!(" GPUs ({}) +{} more \u{2193} ", gpu_count, hidden)
    } else if gpu_count > 1 {
        format!(" GPUs ({}) ", gpu_count)
    } else {
        " GPUs ".to_string()
    };

    let block = Block::default()
        .title(Span::styled(&title, theme::title()))
        .borders(Borders::ALL)
        .border_style(theme::border())
        .border_type(theme::border_type());

    if hw.gpus.is_empty() {
        let paragraph =
            Paragraph::new(Span::styled("No GPUs detected", theme::placeholder())).block(block);
        f.render_widget(paragraph, area);
        return;
    }

    // Below `WIDE_COLUMNS` the clock columns go, for the job and its progress.
    let wide = area.width >= WIDE_COLUMNS;
    let mut header = vec!["Name", "MzkOP/s", "Core"];
    if wide {
        header.extend(["GClk", "MClk"]);
    }
    header.extend(["VRAM", "Temp", "Power", "zkVM", "Job", "Progress"]);
    let header = Row::new(
        header
            .into_iter()
            .map(|h| Cell::from(h).style(theme::table_header())),
    );

    let rows: Vec<Row> = hw
        .gpus
        .iter()
        .enumerate()
        .map(|(i, gpu)| gpu_row(gpu, state, wide).style(theme::striped(i)))
        .collect();

    // As wide as the longest name here, not a share of the spare width: Progress gets that.
    let mut widths = vec![
        Constraint::Length(name_column_width(&hw.gpus)),
        Constraint::Length(9),
        Constraint::Length(5),
    ];
    if wide {
        widths.extend([Constraint::Length(8), Constraint::Length(8)]);
    }
    widths.extend([
        Constraint::Length(12),
        Constraint::Length(10),
        Constraint::Length(10),
        // The longest proof system name, and 4 more.
        Constraint::Length(crate::state::proof_system_column_width()),
        Constraint::Length(12),
        Constraint::Min(18),
    ]);

    let table = Table::new(rows, widths).header(header).block(block);

    f.render_widget(table, area);
}

/// The Temp cell: the core reading, then the hottest VRAM sensor as `V<n>°` when the card reports one
/// (a B580 has twelve VRAM channel sensors, which run hotter than the package under load). Each is
/// colored on its own scale, GDDR being rated hotter than the core.
fn temp_cell(gpu: &GpuInfo) -> Line<'static> {
    let heat = |t: f64, warm: f64, hot: f64| {
        Style::default().fg(if t >= hot {
            theme::red()
        } else if t >= warm {
            theme::yellow()
        } else {
            theme::green()
        })
    };
    let mut spans = vec![match gpu.temp_junction_c.or(gpu.temp_edge_c) {
        Some(t) if gpu.temp_mem_c.is_some() => {
            Span::styled(format!("{t:.0}°"), heat(t, 75.0, 90.0))
        }
        Some(t) => Span::styled(format!("{t:.0}°C"), heat(t, 75.0, 90.0)),
        None => Span::styled("N/A", theme::dim()),
    }];
    if let Some(m) = gpu.temp_mem_c {
        spans.push(Span::styled(format!(" V{m:.0}°"), heat(m, 85.0, 95.0)));
    }
    Line::from(spans)
}

/// After a card's name, why it is clocking itself down (`▼ THERMAL,PL1`); nothing when it is not.
/// The vendor tag `gpu_row` starts a card's name with.
fn vendor_tag(vendor: &GpuVendor) -> &'static str {
    match vendor {
        GpuVendor::Amd => "  AMD ",
        GpuVendor::Nvidia => " NVDA ",
        GpuVendor::Intel => " INTC ",
        GpuVendor::Unknown => " GPU ",
    }
}

/// The Name column's width: the widest of its cells (vendor tag, the card's short name, any
/// throttle marker), no narrower than its header and no wider than 32.
fn name_column_width(gpus: &[GpuInfo]) -> u16 {
    gpus.iter()
        .map(|gpu| {
            vendor_tag(&gpu.vendor).chars().count()
                + 1
                + crate::state::short_gpu_name(&gpu.name).chars().count()
                + throttle_marker(&gpu.throttle_reasons).chars().count()
        })
        .max()
        .unwrap_or(0)
        .clamp(4, 32) as u16
}

fn throttle_marker(reasons: &[String]) -> String {
    if reasons.is_empty() {
        String::new()
    } else {
        format!(" ▼ {}", reasons.join(","))
    }
}

/// The width from which the GPU table shows its clock columns.
const WIDE_COLUMNS: u16 = 120;

/// The card's live figures (load, VRAM in use, power) are not read: Windows has no reader for an
/// AMD or Intel card's (`windows_gpus`), so they show "—", not a 0 that reads as an idle card.
fn live_unread(gpu: &GpuInfo) -> bool {
    cfg!(windows) && matches!(gpu.vendor, GpuVendor::Amd | GpuVendor::Intel)
}

/// A clock for the GPU table: "—" for 0, which the readers use for "not reported".
fn fmt_mhz(mhz: u32) -> String {
    if mhz == 0 {
        "—".to_string()
    } else {
        format!("{mhz}MHz")
    }
}

/// The job a card's row shows: the one proving on it, else the one nearest to it among those
/// attributed to it (submitting, then queued, then any other).
///
/// Not the first job attributed to the card. A job keeps its card after its proof ends, through
/// "Submitting…" and "Done", while look-ahead has the card's next job already proving, so the first
/// match was often a finished job: the row read "Done" or "Submitting…" over a card at 100%.
fn card_job<'a>(jobs: &'a [TrackedJob], pci_bus_id: &str) -> Option<&'a TrackedJob> {
    let rank = |job: &TrackedJob| match job.status {
        MinerJobStatus::Proving { .. } => 0,
        MinerJobStatus::Submitting => 1,
        MinerJobStatus::Queued => 2,
        MinerJobStatus::Fulfilled { .. } => 4,
        _ => 3,
    };
    jobs.iter()
        .filter(|j| !pci_bus_id.is_empty() && j.gpu_bus_id.as_deref() == Some(pci_bus_id))
        .min_by_key(|j| rank(j))
}

/// What a GPU row says while Windows moves its proof's memory off the card for another program's
/// (`WorkerPool::gpu_spills`): how much is off it, and once the proof is being stopped to run again
/// where it fits, that.
fn spill_text(spill: zkminer_prover::dispatcher::GpuSpill) -> String {
    let gib = spill.evicted_mib as f64 / 1024.0;
    if spill.stopping {
        format!("⚠ {gib:.1} GiB in RAM: stopping")
    } else {
        format!("⚠ {gib:.1} GiB paged to RAM")
    }
}

fn gpu_row<'a>(gpu: &'a GpuInfo, state: &'a MinerState, wide: bool) -> Row<'a> {
    let gpu_color = theme::usage_color(gpu.gpu_usage_percent);

    let pwr_pct = if gpu.power_cap_watts > 0.0 {
        (gpu.power_watts / gpu.power_cap_watts * 100.0) as u32
    } else {
        0
    };
    let pwr_color = theme::usage_color(pwr_pct);

    let vendor_bg = match gpu.vendor {
        GpuVendor::Amd => theme::amd_red(),
        GpuVendor::Nvidia => theme::nvidia_green(),
        GpuVendor::Intel => theme::intel_blue(),
        GpuVendor::Unknown => theme::overlay(),
    };

    // This card's score: its SP1 and RISC Zero results blended (`benchmark::gpu_zkops`).
    let zkops_str = if let Some(suite) = &state.benchmark_results {
        // Join on physical identity, NOT on `gpu.index`. `gpu.index` is a display
        // ordinal over all DRM cards; benchmark rows are keyed in the prover's
        // per-vendor index space. On a box whose first DRM card is a non-proving
        // AMD GPU the two are off by one, and this column showed each card its
        // neighbour's score. `None` = no row for this card; render "--", never a
        // positional guess.
        // A card with no row or no score shows "--", never a guess.
        gpu.benchmark_device_id(suite)
            .and_then(|device_id| {
                zkminer_prover::benchmark::gpu_zkops(&suite.device_benchmarks, &device_id)
            })
            .map_or("--".to_string(), |score| format!("{:.2}", score / 1e6))
    } else {
        "--".to_string()
    };

    let gpu_job = card_job(&state.active_jobs, &gpu.pci_bus_id);
    let spill = state.gpu_spills.get(&gpu.pci_bus_id).copied();
    // The zkVM and wrap of the job on the card: what it is proving with, or about to.
    let zkvm_str = gpu_job.map_or_else(|| "—".to_string(), |job| state.job_zkvm_text(job));

    let (job_str, progress_str, progress_style) = if let Some(job) = gpu_job {
        let id = format!("{}", job.info.job_id);
        let id_short = if id.len() > 10 {
            format!("{}…", &id[..10])
        } else {
            id
        };
        match &job.status {
            // What it is waiting on now (a transaction, memory, a retry), where the status would say
            // something older (`JobNote`).
            _ if state.job_note_text(job).is_some() => (
                id_short,
                state.job_note_text(job).unwrap_or_default(),
                theme::warning(),
            ),
            // Said in place of the bar: the proof is running many times slower than it shows.
            MinerJobStatus::Proving { .. } if spill.is_some() => (
                id_short,
                spill.map(spill_text).unwrap_or_default(),
                theme::warning(),
            ),
            MinerJobStatus::Proving { .. } => {
                let text = match state.proving_fraction(job) {
                    Some(f) => {
                        let (filled, empty) = theme::progress_bar(f, 12);
                        format!("{}{} {:.0}%", filled, empty, f * 100.0)
                    }
                    // Nothing to weigh the stages by: how long it has run, not a bar at 0%.
                    None => format!("proving {}", format_duration(state.proving_secs(job))),
                };
                (id_short, text, Style::default().fg(theme::green()))
            }
            // Explicit, not the `_ => "Pending"` catch-all: a queued job holds collateral
            // and is waiting for a card, which an operator must be able to tell apart from
            // one that is actually proving.
            MinerJobStatus::Queued => (
                id_short,
                "Queued — waiting for a GPU".to_string(),
                theme::dim(),
            ),
            MinerJobStatus::Submitting => (id_short, "Submitting…".to_string(), theme::warning()),
            MinerJobStatus::Fulfilled { .. } => (id_short, "Done".to_string(), theme::positive()),
            _ => (id_short, "Pending".to_string(), theme::dim()),
        }
    } else {
        ("—".to_string(), "Idle".to_string(), theme::dim())
    };

    let unread = live_unread(gpu);
    let mut cells = vec![
        Cell::from(Line::from(vec![
            Span::styled(
                vendor_tag(&gpu.vendor),
                Style::default()
                    .fg(theme::base())
                    .bg(vendor_bg)
                    .add_modifier(ratatui::style::Modifier::BOLD),
            ),
            Span::styled(
                format!(" {}", crate::state::short_gpu_name(&gpu.name)),
                theme::bold(),
            ),
            Span::styled(throttle_marker(&gpu.throttle_reasons), theme::warning()),
        ])),
        Cell::from(zkops_str).style(theme::metric()),
        if unread {
            Cell::from("  —").style(theme::dim())
        } else {
            Cell::from(format!("{:3}%", gpu.gpu_usage_percent))
                .style(Style::default().fg(gpu_color))
        },
    ];
    if wide {
        // 0 is "not reported": xe exposes no memory clock, and an Intel core clock is not read
        // while the card sleeps (reading it wakes the card).
        cells.push(Cell::from(fmt_mhz(gpu.gpu_clock_mhz)));
        cells.push(Cell::from(fmt_mhz(gpu.mem_clock_mhz)));
    }
    let total = if gpu.vram_total_bytes > 0 {
        fmt_bytes(gpu.vram_total_bytes)
    } else {
        "—".to_string()
    };
    cells.push(Cell::from(if unread {
        format!("—/{total}")
    } else {
        format!("{}/{}", fmt_bytes(gpu.vram_used_bytes), total)
    }));
    cells.push(Cell::from(temp_cell(gpu)));
    cells.push(if unread {
        Cell::from("—").style(theme::dim())
    } else {
        Cell::from(format!(
            "{:.0}/{:.0}W",
            gpu.power_watts, gpu.power_cap_watts
        ))
        .style(Style::default().fg(pwr_color))
    });
    cells.push(Cell::from(zkvm_str));
    cells.push(Cell::from(job_str).style(theme::identifier()));
    cells.push(Cell::from(progress_str).style(progress_style));
    Row::new(cells)
}

// ---------------------------------------------------------------------------
// Wallet & Staking panel (left)
// ---------------------------------------------------------------------------

fn render_wallet_staking(f: &mut Frame, area: Rect, state: &MinerState) {
    // In full where the panel has room for it (inside its borders), so it can be copied.
    let full_fits = state.address.len() + 2 <= area.width as usize;
    let addr_display = if state.address.is_empty() {
        "N/A".to_string()
    } else if full_fits || state.address.len() <= 10 {
        state.address.clone()
    } else {
        format!(
            "{}...{}",
            &state.address[..6],
            &state.address[state.address.len() - 4..]
        )
    };

    // The mining state, the RPC and the block are in the status bar, once.
    let mut lines: Vec<Line> = vec![
        // Line 1: the address (in full on the Wallet tab, 4)
        Line::from(vec![
            Span::styled(addr_display, theme::identifier()),
            Span::styled(
                if full_fits {
                    ""
                } else {
                    "  4:wallet for the full address"
                },
                theme::dim(),
            ),
        ]),
        // Line 2: balances
        Line::from(vec![
            Span::styled("ETH ", theme::dim()),
            Span::styled(
                format_eth_balance(state.eth_balance),
                Style::default().fg(theme::text()),
            ),
            Span::styled("     HEMI ", theme::dim()),
            Span::styled(
                format_token_amount(state.hemi_balance),
                Style::default().fg(theme::text()),
            ),
        ]),
    ];

    if let Some(stake) = &state.stake_info {
        let stake_pct = if stake.total_staked > 0 {
            (stake.locked_collateral as f64 / stake.total_staked as f64 * 100.0) as u32
        } else {
            0
        };
        let bar_ratio = stake_pct as f64 / 100.0;
        let (bar_filled, bar_empty) = theme::progress_bar(bar_ratio, 20);
        let bar_color = theme::usage_color(stake_pct);

        let mut staking_spans = vec![
            Span::styled("Staked ", theme::dim()),
            Span::styled(
                format_token_amount(stake.total_staked),
                Style::default().fg(theme::text()),
            ),
            Span::styled("  Locked ", theme::dim()),
            Span::styled(
                format_token_amount(stake.locked_collateral),
                Style::default().fg(theme::text()),
            ),
            Span::styled("  Free collateral ", theme::dim()),
            Span::styled(
                format_token_amount(stake.available_collateral),
                theme::positive(),
            ),
        ];

        if stake.unstake_amount > 0 {
            staking_spans.push(Span::styled(
                format!("  Unstaking {}", format_token_amount(stake.unstake_amount)),
                theme::warning(),
            ));
        }

        // Line 3: staked / locked / free collateral
        lines.push(Line::from(staking_spans));

        // Line 4: the verdict — "can I actually feed all my GPUs?"
        //
        // ABOVE the utilization bar on purpose: this panel is `Constraint::Max(8) // shrinks
        // first` (see render()), so the LAST line is the first to vanish. The bar is
        // decorative; the verdict is the whole point of the panel.
        //
        // Split across two SHORT lines, not one. The panel is Percentage(50) of the terminal,
        // so a 120-column terminal gives this widget ~58 cells — and the single-line version
        // was 62, which rendered as "run `zkminer stake 4" at 120 cols: silently truncated to
        // a valid, parseable, FLOORED amount. An operator would stop the miner, stake 4.00
        // against a 4.25 shortfall, restart, and still be 1-of-2. Truncation must never be
        // able to turn the remedy into a smaller legal number, so the command goes on its own
        // line and is kept the shortest thing here.
        // While a share cap holds claims back, a verdict of "fundable" misleads (it counts free
        // collateral only) and its line would push the cap's lines past the panel's six rows: it
        // shows only when starved, where its remedy is the one that matters.
        let headroom = state
            .collateral_headroom
            .as_ref()
            .filter(|h| h.is_starved() || state.collateral_cap_limit.is_none());
        if let Some(h) = headroom {
            let starved = h.is_starved();
            lines.push(Line::from(vec![
                Span::styled("Slots fundable ", theme::dim()),
                Span::styled(
                    format!("{}/{}", h.fundable, h.wanted),
                    if starved {
                        theme::warning()
                    } else {
                        theme::positive()
                    },
                ),
                if starved {
                    Span::styled(
                        format!(
                            "  ⚠ short {}",
                            zkminer_chain::staking::fmt_hemi_ceil(h.shortfall)
                        ),
                        theme::warning(),
                    )
                } else {
                    Span::styled(
                        format!("  at {} per claim", format_token_amount(h.per_claim)),
                        theme::dim(),
                    )
                },
            ]));
            if starved {
                lines.push(Line::from(Span::styled(
                    format!(
                        "→ zkminer stake {}",
                        zkminer_chain::staking::fmt_hemi_ceil(h.shortfall)
                    ),
                    theme::warning(),
                )));
            }
        }

        // Line 4b: a share cap that holds claims back though collateral is free (the verdict above
        // counts free collateral only, and read "fundable" while the cap left cards idle). Three
        // short lines, the amounts on one of their own: like the remedy above, an amount on screen
        // must be whole at any width (the panel is ~38 cells at 80 columns). The cap is rounded
        // down and the rest up, so the comparison shown is never false.
        if let Some(c) = &state.collateral_cap_limit {
            // The stake-wide share with an amount that lifts it: the remedy takes the third line
            // (shortest, like the one above, so no width clips it to a smaller legal number) and the
            // count moves up beside the share.
            let stake_more = c.stake_more.filter(|_| !c.kept_for_waiting);
            let mut capped = vec![
                Span::styled("Capped ", theme::dim()),
                Span::styled(format!("by its {} share", c.share), theme::warning()),
            ];
            if stake_more.is_some() {
                capped.push(Span::styled(
                    format!(", {} held back", c.jobs),
                    theme::warning(),
                ));
            }
            lines.push(Line::from(capped));
            lines.push(Line::from(Span::styled(
                format!(
                    "{}+{} > {} HEMI",
                    zkminer_chain::staking::fmt_hemi_ceil(c.held),
                    zkminer_chain::staking::fmt_hemi_ceil(c.required),
                    fmt_hemi_floor(c.cap)
                ),
                theme::warning(),
            )));
            let why = if c.kept_for_waiting {
                "room kept for witness"
            } else {
                "stake more"
            };
            lines.push(Line::from(Span::styled(
                match stake_more {
                    Some(more) => format!(
                        "→ zkminer stake {}",
                        zkminer_chain::staking::fmt_hemi_ceil(more)
                    ),
                    None => format!("→ {} held back: {why}", c.jobs),
                },
                theme::warning(),
            )));
        }

        // Line 5: utilization bar
        lines.push(Line::from(vec![
            Span::styled(bar_filled, Style::default().fg(bar_color)),
            Span::styled(bar_empty, theme::dim()),
            Span::styled(
                format!(" {}% utilized", stake_pct),
                Style::default().fg(bar_color),
            ),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            no_data_text(state, "staking info"),
            theme::placeholder(),
        )));
    }

    let block = Block::default()
        .title(Span::styled(" Wallet & Staking ", theme::title()))
        .borders(Borders::ALL)
        .border_style(theme::border())
        .border_type(theme::border_type());

    f.render_widget(Paragraph::new(lines).block(block), area);
}

// ---------------------------------------------------------------------------
// Performance panel (right)
// ---------------------------------------------------------------------------

fn render_performance(f: &mut Frame, area: Rect, state: &MinerState) {
    let mut lines: Vec<Line> = Vec::new();

    if let Some(stats) = &state.prover_stats {
        let (rate, total) = compute_success_rate(stats);
        let rate_pct = rate * 100.0;
        let rate_style = if rate >= 0.95 {
            theme::positive()
        } else if rate >= 0.80 {
            theme::warning()
        } else {
            theme::error()
        };
        let daily_wei = compute_daily_earning_rate(stats);

        // Line 1: success rate ("—" with no finished job: 0 of 0 is no rate, not 100%)
        lines.push(Line::from(vec![
            Span::styled("Success  ", theme::dim()),
            Span::styled(
                format_rate(rate_pct, total),
                if total == 0 { theme::dim() } else { rate_style },
            ),
            Span::styled(
                format!("  ({}/{})", stats.jobs_fulfilled, total),
                theme::dim(),
            ),
        ]));

        // Line 2: total earned
        lines.push(Line::from(vec![
            Span::styled("Earned   ", theme::dim()),
            Span::styled(
                format!("{} $HEMI", format_token_amount(stats.total_earned)),
                theme::metric(),
            ),
        ]));

        // Line 3: daily rate
        lines.push(Line::from(vec![
            Span::styled("Rate     ", theme::dim()),
            Span::styled(
                format!("~{} $HEMI/day", format_token_amount(daily_wei)),
                Style::default().fg(theme::text()),
            ),
        ]));

        // Line 4: fulfilled / slashed / released (spelled out)
        let slashed_style = if stats.jobs_slashed > 0 {
            theme::error()
        } else {
            theme::dim()
        };

        lines.push(Line::from(vec![
            Span::styled("Fulfilled ", theme::dim()),
            Span::styled(format!("{}", stats.jobs_fulfilled), theme::positive()),
            Span::styled("  Slashed ", theme::dim()),
            Span::styled(format!("{}", stats.jobs_slashed), slashed_style),
            Span::styled("  Released ", theme::dim()),
            Span::styled(
                format!("{}", stats.jobs_released),
                Style::default().fg(theme::text()),
            ),
        ]));

        // Line 5: this session's net (the lines above are the prover's on-chain totals, gross).
        lines.push(session_net_line("Session  ", state));
    } else {
        lines.push(Line::from(Span::styled(
            no_data_text(state, "stats"),
            theme::placeholder(),
        )));
    }

    let block = Block::default()
        .title(Span::styled(" Performance ", theme::title()))
        .borders(Borders::ALL)
        .border_style(theme::border())
        .border_type(theme::border_type());

    f.render_widget(Paragraph::new(lines).block(block), area);
}

// ---------------------------------------------------------------------------
// Active jobs
// ---------------------------------------------------------------------------

fn render_active_jobs(f: &mut Frame, area: Rect, state: &MinerState) {
    let block = Block::default()
        .title(Span::styled(
            // Locks held but not being proven are on the Jobs page; say they exist.
            match state
                .kept_locks
                .iter()
                .filter(|k| {
                    !state
                        .active_jobs
                        .iter()
                        .any(|a| a.info.job_id == k.info.job_id)
                })
                .count()
            {
                0 => format!(" Active Jobs ({}) ", state.active_jobs.len()),
                held => format!(
                    " Active Jobs ({}, +{held} held: see Jobs) ",
                    state.active_jobs.len()
                ),
            },
            theme::title(),
        ))
        .borders(Borders::ALL)
        .border_style(theme::border())
        .border_type(theme::border_type());

    if state.active_jobs.is_empty() {
        let paragraph =
            Paragraph::new(Span::styled("No active jobs", theme::placeholder())).block(block);
        f.render_widget(paragraph, area);
        return;
    }

    let header = Row::new(vec![
        Cell::from("Job ID").style(theme::table_header()),
        Cell::from("GPU").style(theme::table_header()),
        Cell::from("Prover").style(theme::table_header()),
        Cell::from("Cycles").style(theme::table_header()),
        Cell::from("Price").style(theme::table_header()),
        Cell::from("Progress").style(theme::table_header()),
    ]);

    let rows: Vec<Row> = state
        .active_jobs
        .iter()
        .enumerate()
        .map(|(i, job)| {
            let id_short = format!("{}...", &format!("{}", job.info.job_id)[..10]);

            // Resolve the owning card by bus id. Unknown means "not yet dispatched",
            // NOT "CPU" -- the old code printed CPU for every CUDA proof, on the same
            // row whose Prover column read `risc0:cuda:1`.
            let gpu_str = match job.gpu_bus_id.as_deref() {
                Some(bus) => state
                    .hardware
                    .gpus
                    .iter()
                    .find(|g| g.pci_bus_id == bus)
                    .map(|g| format!("GPU{}", g.index))
                    .unwrap_or_else(|| "GPU?".to_string()),
                None => "--".to_string(),
            };

            let cycles_str = format_compact(job.estimated_cycles as f64);

            let status_str = match &job.status {
                // What it is waiting on now, where the status would say something older.
                _ if state.job_note_text(job).is_some() => {
                    state.job_note_text(job).unwrap_or_default()
                }
                MinerJobStatus::Proving { .. } => {
                    let secs = format_duration(state.proving_secs(job));
                    let stage = state.proving_stage_label(job).unwrap_or_default();
                    match state.proving_fraction(job) {
                        Some(f) => {
                            let (filled, empty) = theme::progress_bar(f, 15);
                            format!("{}{} {:.0}% {secs} {stage}", filled, empty, f * 100.0)
                        }
                        // Nothing to weigh the stages by: how long, not a bar stuck at 0%.
                        None => format!("Proving for {secs} {stage}"),
                    }
                }
                // Queued jobs hold collateral but are not on a card yet — say so plainly
                // rather than falling through to a generic label.
                MinerJobStatus::Queued => "Queued (waiting for GPU)".to_string(),
                MinerJobStatus::Submitting => "Submitting...".to_string(),
                MinerJobStatus::Fulfilled { payout: 0 } => "Fulfilled".to_string(),
                MinerJobStatus::Fulfilled { payout } => {
                    format!("Fulfilled ({})", format_token_amount(*payout))
                }
                _ => "Unknown".to_string(),
            };

            // What the claim locked, as the Jobs page shows.
            let price = if job.info.settled_price > 0 {
                job.info.settled_price
            } else {
                job.current_price
            };
            let price_str = format!("{} HEMI", format_token_amount(price));

            Row::new(vec![
                Cell::from(id_short).style(theme::identifier()),
                Cell::from(gpu_str),
                Cell::from(job.prover_backend.as_str()).style(theme::accent()),
                Cell::from(cycles_str),
                Cell::from(price_str),
                Cell::from(status_str),
            ])
            .style(theme::striped(i))
        })
        .collect();

    let widths = [
        Constraint::Length(14),
        Constraint::Length(5),
        Constraint::Length(10),
        Constraint::Length(8),
        Constraint::Length(14),
        Constraint::Min(20),
    ];

    let table = Table::new(rows, widths).header(header).block(block);

    f.render_widget(table, area);
}

// ---------------------------------------------------------------------------
// Recent activity
// ---------------------------------------------------------------------------

fn render_activity(f: &mut Frame, area: Rect, state: &MinerState) {
    let items: Vec<ListItem> = state
        .activity_log
        .iter()
        .rev()
        .take(10)
        .map(|entry| {
            let color = match entry.level {
                LogLevel::Info => theme::text(),
                LogLevel::Warn => theme::yellow(),
                LogLevel::Error => theme::red(),
                LogLevel::Success => theme::green(),
            };

            let time = crate::clock::local_hms(entry.timestamp);
            ListItem::new(Line::from(vec![
                Span::styled(format!("[{}] ", time), theme::dim()),
                Span::styled(&entry.message, Style::default().fg(color)),
            ]))
        })
        .collect();

    let block = Block::default()
        .title(Span::styled(" Recent Activity ", theme::title()))
        .borders(Borders::ALL)
        .border_style(theme::border())
        .border_type(theme::border_type());

    let list = List::new(items).block(block);
    f.render_widget(list, area);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// What a panel shows before it has data: "Loading …" while the first chain read can still be on
/// its way, then that the RPC is unreachable and since when, instead of loading for ever.
pub fn no_data_text(state: &MinerState, what: &str) -> String {
    no_data_text_at(state, what, state.chain_link(), state.started_at.elapsed())
}

pub(crate) fn no_data_text_at(
    state: &MinerState,
    what: &str,
    link: crate::state::ChainLink,
    since_start: std::time::Duration,
) -> String {
    use crate::state::ChainLink;
    match (link, state.last_refresh) {
        (ChainLink::Down, Some(last)) => format!(
            "No data — RPC unreachable (last ok {})",
            crate::clock::local_hms(last)
        ),
        (ChainLink::Down, None) if since_start.as_secs() >= crate::state::CHAIN_UP_SECS => {
            "No data — RPC unreachable (no read has succeeded yet)".to_string()
        }
        _ => format!("Loading {what}..."),
    }
}

/// Format a token amount from raw wei (u128) to human-readable string.
pub fn format_token_amount(amount: u128) -> String {
    let whole = amount / 1_000_000_000_000_000_000;
    let frac = (amount % 1_000_000_000_000_000_000) / 1_000_000_000_000_000; // 3 decimal places
    if frac > 0 {
        format!("{}.{:03}", whole, frac)
    } else {
        format!("{}.0", whole)
    }
}

/// The ETH balance as [`format_token_amount`] does, or "—" before it has been read (not "0.0",
/// which would read as an empty wallet).
pub fn format_eth_balance(balance: Option<u128>) -> String {
    balance.map_or_else(|| "—".to_string(), format_token_amount)
}

/// Format a large number with K/M suffix (e.g. 98432 → "98.4K", 1200000 → "1.20M").
fn format_compact(n: f64) -> String {
    if n >= 1_000_000.0 {
        format!("{:.2}M", n / 1_000_000.0)
    } else if n >= 1_000.0 {
        format!("{:.1}K", n / 1_000.0)
    } else {
        format!("{:.0}", n)
    }
}

/// Compute success rate from prover statistics.
/// Returns (rate 0.0–1.0, total_jobs). Returns (1.0, 0) if no jobs yet.
/// A success rate as a percentage, or "—" with no finished job (`total` 0).
pub fn format_rate(rate_pct: f64, total: u64) -> String {
    if total == 0 {
        "—".to_string()
    } else {
        format!("{rate_pct:.1}%")
    }
}

/// HEMI wei with its sign: "+12.5", "-3.0".
pub fn format_signed_hemi(wei: i128) -> String {
    let sign = if wei < 0 { "-" } else { "+" };
    format!("{sign}{}", format_token_amount(wei.unsigned_abs()))
}

/// This session's net in HEMI (payouts less release penalties and slashed collateral) and the gas
/// it spent in ETH, which the miner cannot price in HEMI: "+12.5 $HEMI before gas · gas 0.0012 ETH".
pub fn session_net_text(state: &MinerState) -> String {
    let m = &state.session_money;
    if m.finished() == 0 && state.gas_spent == 0 {
        return "— (no job finished yet)".to_string();
    }
    format!(
        "{} $HEMI before gas · gas {}",
        format_signed_hemi(m.net_before_gas()),
        zkminer_chain::gas::fmt_eth(state.gas_spent, true)
    )
}

/// [`session_net_text`] after `label`, coloured by its sign.
pub fn session_net_line(label: &'static str, state: &MinerState) -> Line<'static> {
    let net = state.session_money.net_before_gas();
    let style = if state.session_money.finished() == 0 {
        theme::dim()
    } else if net < 0 {
        theme::error()
    } else {
        theme::positive()
    };
    Line::from(vec![
        Span::styled(label, theme::dim()),
        Span::styled(session_net_text(state), style),
    ])
}

pub fn compute_success_rate(stats: &ProverStatistics) -> (f64, u64) {
    let total = stats.jobs_fulfilled + stats.jobs_slashed + stats.jobs_released;
    if total == 0 {
        return (1.0, 0);
    }
    (stats.jobs_fulfilled as f64 / total as f64, total)
}

/// Compute daily earning rate in wei.
/// Uses first_fulfillment_at → now elapsed time.
pub fn compute_daily_earning_rate(stats: &ProverStatistics) -> u128 {
    if stats.first_fulfillment_at == 0 || stats.total_earned == 0 {
        return 0;
    }
    let now = chrono::Utc::now().timestamp() as u64;
    let elapsed_secs = now.saturating_sub(stats.first_fulfillment_at);
    if elapsed_secs < 86400 {
        // Less than a day — extrapolate from what we have
        if elapsed_secs == 0 {
            return stats.total_earned;
        }
        return stats.total_earned * 86400 / elapsed_secs as u128;
    }
    let days = elapsed_secs as u128 / 86400;
    if days == 0 {
        return stats.total_earned;
    }
    stats.total_earned / days
}

/// Format seconds into a human-readable duration.
pub fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else if secs < 86400 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d {}h", secs / 86400, (secs % 86400) / 3600)
    }
}

/// `wei` in HEMI to the cent, rounded down (`staking::fmt_hemi_ceil`'s counterpart): a cap shown
/// never reads higher than it is.
fn fmt_hemi_floor(wei: u128) -> String {
    const ONE_HEMI_WEI: u128 = 1_000_000_000_000_000_000;
    let cents = wei / (ONE_HEMI_WEI / 100);
    format!("{}.{:02}", cents / 100, cents % 100)
}

#[cfg(test)]
mod headroom_verdict_tests {
    use super::*;
    use crate::state::HeadroomView;
    use ratatui::{backend::TestBackend, Terminal};

    const HEMI: u128 = 1_000_000_000_000_000_000;

    /// Terminal widths to check. The panel is `Percentage(50)` of the terminal, so the widget
    /// gets HALF of these — which is the trap the first version of this test fell into: it
    /// called `render_wallet_staking(f, f.area(), ..)` and handed the widget 120 columns it
    /// never gets in production (it gets 60). The single-line verdict passed that test and
    /// still rendered "run `zkminer stake 4" on a real 120-column terminal.
    const WIDTHS: [(u16, u16); 7] = [
        (200, 40),
        (160, 40),
        (128, 40),
        (120, 40),
        (100, 30),
        (80, 40),
        (80, 20),
    ];

    fn state_with(headroom: Option<HeadroomView>) -> MinerState {
        MinerState {
            stake_info: Some(zkminer_chain::staking::StakeInfo {
                total_staked: 3750 * HEMI,
                locked_collateral: 2955 * HEMI,
                available_collateral: 295 * HEMI,
                unstake_amount: 0,
                unstake_request_time: 0,
                deposit_block: 0,
                read_block: None,
            }),
            collateral_headroom: headroom,
            ..Default::default()
        }
    }

    /// Render the WHOLE dashboard, exactly as `app.rs` does, and read the screen back.
    fn screen(headroom: Option<HeadroomView>, w: u16, h: u16) -> Vec<String> {
        let state = state_with(headroom);
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|f| render(f, f.area(), &state)).unwrap();
        let buf = term.backend().buffer().clone();
        (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect()
    }

    fn line_with<'a>(rows: &'a [String], needle: &str) -> Option<&'a String> {
        rows.iter().find(|l| l.contains(needle))
    }

    /// On testnet the free-collateral verdict read "Slots fundable 4/2" in green while the
    /// per-submitter cap (half of a 585 HEMI stake) held the miner to two locks and left a card
    /// idle; nothing on screen said so. A share cap that refuses claims now has its own lines, and
    /// like the remedy above, its amounts are whole wherever they show (never clipped to a smaller
    /// number), with a cap rounded down so the comparison is never false.
    #[test]
    fn a_share_cap_holding_claims_back_is_shown_whole_at_every_width() {
        let fundable = Some(HeadroomView {
            fundable: 4,
            wanted: 2,
            per_claim: 100 * HEMI,
            shortfall: 0,
        });
        for (w, h) in WIDTHS {
            let mut state = state_with(fundable);
            state.collateral_cap_limit = Some(crate::state::CapLimitView {
                share: "submitter",
                held: 2812 * HEMI + HEMI / 2,
                required: 100 * HEMI,
                // 2_900.505: shown 2900.50, never 2900.51.
                cap: 2900 * HEMI + HEMI / 2 + HEMI / 200,
                jobs: 3,
                kept_for_waiting: false,
                stake_more: None,
            });
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| render(f, f.area(), &state)).unwrap();
            let buf = term.backend().buffer().clone();
            let rows: Vec<String> = (0..buf.area.height)
                .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect())
                .collect();
            // Any row showing part of the amounts shows all of them.
            for row in rows
                .iter()
                .filter(|r| r.contains("2812") || r.contains("2900"))
            {
                assert!(
                    row.contains("2812.50+100.00 > 2900.50 HEMI"),
                    "{w}x{h}: clipped: [{}]",
                    row.trim()
                );
            }
            if w >= 80 && h >= 40 {
                assert!(
                    line_with(&rows, "by its submitter share").is_some(),
                    "{w}x{h}:
{}",
                    rows.join(
                        "
"
                    )
                );
                assert!(
                    line_with(&rows, "2812.50+100.00 > 2900.50 HEMI").is_some(),
                    "{w}x{h}:
{}",
                    rows.join(
                        "
"
                    )
                );
            }
            if let Some(more) = line_with(&rows, "held back") {
                assert!(
                    more.contains("→ 3 held back: stake more"),
                    "{w}x{h}: [{}]",
                    more.trim()
                );
            }
            // The panel's six rows hold the cap's three lines (the verdict gives way to them).
            if w >= 80 && h >= 40 {
                assert!(
                    line_with(&rows, "held back").is_some(),
                    "{w}x{h}:
{}",
                    rows.join(
                        "
"
                    )
                );
                assert!(line_with(&rows, "Slots fundable").is_none(), "{w}x{h}");
            }
        }
        // No cap refusal this pass: no line.
        let rows = screen(fundable, 128, 40);
        assert!(line_with(&rows, "Capped").is_none());
    }

    /// H21: when the stake-wide share holds claims back, the dashboard says how much to stake, and
    /// like every remedy on screen the amount is whole at every width.
    #[test]
    fn the_stake_share_line_names_the_stake_that_lifts_it() {
        let fundable = Some(HeadroomView {
            fundable: 4,
            wanted: 2,
            per_claim: 100 * HEMI,
            shortfall: 0,
        });
        for (w, h) in WIDTHS {
            let mut state = state_with(fundable);
            state.collateral_cap_limit = Some(crate::state::CapLimitView {
                share: "stake",
                held: 100 * HEMI,
                required: 100 * HEMI,
                cap: 100 * HEMI,
                jobs: 2,
                kept_for_waiting: false,
                stake_more: Some(200 * HEMI + 1),
            });
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| render(f, f.area(), &state)).unwrap();
            let buf = term.backend().buffer().clone();
            let rows: Vec<String> = (0..buf.area.height)
                .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect())
                .collect();
            if let Some(cmd) = line_with(&rows, "zkminer stake") {
                assert!(
                    cmd.contains("→ zkminer stake 200.01"),
                    "{w}x{h}: clipped: [{}]",
                    cmd.trim()
                );
            }
            if w >= 80 && h >= 40 {
                assert!(
                    line_with(&rows, "zkminer stake 200.01").is_some(),
                    "{w}x{h}"
                );
            }
            // Room kept for a waiting witness job: more stake is not the remedy, no amount.
            state
                .collateral_cap_limit
                .as_mut()
                .unwrap()
                .kept_for_waiting = true;
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            term.draw(|f| render(f, f.area(), &state)).unwrap();
            let buf = term.backend().buffer().clone();
            let rows: Vec<String> = (0..buf.area.height)
                .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect())
                .collect();
            assert!(line_with(&rows, "zkminer stake").is_none(), "{w}x{h}");
        }
    }

    /// THE fund-safety invariant: whatever amount reaches the screen must be the FULL amount.
    ///
    /// Truncation here is worse than omission. `parse_hemi` accepts "4" and "4.2" happily, so
    /// a clipped "zkminer stake 4" is a legal command for a smaller number — the operator
    /// stops the miner, stakes 4.00 against a 4.25 shortfall, restarts, and is still 1-of-2.
    #[test]
    fn the_remedy_amount_is_never_truncated_at_any_terminal_width() {
        let shortfall = 4_250_000_000_000_000_000; // the 2026-08-08 incident
        for (w, h) in WIDTHS {
            let rows = screen(
                Some(HeadroomView {
                    fundable: 1,
                    wanted: 2,
                    per_claim: 150 * HEMI,
                    shortfall,
                }),
                w,
                h,
            );
            let cmd = line_with(&rows, "zkminer stake")
                .unwrap_or_else(|| panic!("{w}x{h}: no remedy on screen:\n{}", rows.join("\n")));
            assert!(
                cmd.contains("zkminer stake 4.25"),
                "{w}x{h}: remedy truncated to a smaller legal amount: [{}]",
                cmd.trim()
            );
        }
    }

    /// The verdict itself must survive too — it is the line that says there IS a problem.
    #[test]
    fn the_verdict_survives_at_every_terminal_width() {
        for (w, h) in WIDTHS {
            let rows = screen(
                Some(HeadroomView {
                    fundable: 1,
                    wanted: 2,
                    per_claim: 150 * HEMI,
                    shortfall: 4_250_000_000_000_000_000,
                }),
                w,
                h,
            );
            let v = line_with(&rows, "Slots fundable")
                .unwrap_or_else(|| panic!("{w}x{h}: verdict absent:\n{}", rows.join("\n")));
            assert!(v.contains("1/2"), "{w}x{h}: counts lost: [{}]", v.trim());
            assert!(
                v.contains("short 4.25"),
                "{w}x{h}: shortfall lost: [{}]",
                v.trim()
            );
        }
    }

    /// A shortfall that is not a clean cent must round UP on screen; the displayed number is
    /// pasted into `zkminer stake`, and a floored one leaves the slot unfundable.
    #[test]
    fn displayed_shortfall_rounds_up() {
        let rows = screen(
            Some(HeadroomView {
                fundable: 1,
                wanted: 2,
                per_claim: 150 * HEMI,
                shortfall: 4_250_000_000_000_000_001,
            }),
            160,
            40,
        );
        assert!(
            line_with(&rows, "zkminer stake 4.26").is_some(),
            "must round up:\n{}",
            rows.join("\n")
        );
    }

    /// Healthy: a verdict, but no alarm and no command.
    #[test]
    fn healthy_verdict_is_quiet() {
        let rows = screen(
            Some(HeadroomView {
                fundable: 2,
                wanted: 2,
                per_claim: 50 * HEMI,
                shortfall: 0,
            }),
            160,
            40,
        );
        let v = line_with(&rows, "Slots fundable").expect("verdict missing");
        assert!(v.contains("2/2"), "got: [{}]", v.trim());
        assert!(
            line_with(&rows, "zkminer stake").is_none(),
            "must not nag when healthy"
        );
        assert!(
            line_with(&rows, "⚠").is_none(),
            "must not warn when healthy"
        );
    }

    /// No observed per-claim price => no verdict. Better silent than a guessed green tick:
    /// a false healthy reading is what hid the incident for hours.
    #[test]
    fn absent_headroom_renders_nothing_rather_than_guessing() {
        let rows = screen(None, 160, 40);
        assert!(
            line_with(&rows, "Slots fundable").is_none(),
            "invented a verdict"
        );
        assert!(
            line_with(&rows, "Staked").is_some(),
            "rest of the panel must still render"
        );
    }

    /// The verdict must outlive the decorative utilization bar when the panel is squeezed —
    /// it is ordered above it for exactly this reason.
    #[test]
    fn the_verdict_outlives_the_utilization_bar_when_squeezed() {
        let rows = screen(
            Some(HeadroomView {
                fundable: 1,
                wanted: 2,
                per_claim: 150 * HEMI,
                shortfall: 4_250_000_000_000_000_000,
            }),
            80,
            20,
        );
        assert!(
            line_with(&rows, "Slots fundable").is_some(),
            "verdict died before the bar:\n{}",
            rows.join("\n")
        );
    }
}

#[cfg(test)]
mod card_job_tests {
    use super::*;

    fn job(id: u8, bus: Option<&str>, status: MinerJobStatus) -> TrackedJob {
        let info = zkminer_chain::jobs::JobInfo {
            job_id: alloy_primitives::B256::repeat_byte(id),
            ..Default::default()
        };
        TrackedJob {
            info,
            status,
            current_price: 0,
            gpu_bus_id: bus.map(str::to_string),
            prover_backend: String::new(),
            estimated_cycles: 0,
        }
    }

    /// A card's previous job is still being fulfilled, or is done, when look-ahead starts its next
    /// one: the row must show the job on the card, not the first in the list.
    #[test]
    fn the_row_shows_the_job_proving_on_the_card() {
        let card = "0000:08:0f.0";
        let proving = MinerJobStatus::Proving {
            progress: 0.1,
            elapsed_secs: 3,
        };
        let jobs = vec![
            job(1, Some(card), MinerJobStatus::Fulfilled { payout: 1 }),
            job(2, Some(card), MinerJobStatus::Submitting),
            job(3, Some("0000:06:10.0"), proving.clone()),
            job(4, Some(card), proving),
            job(5, None, MinerJobStatus::Queued),
        ];
        let shown = card_job(&jobs, card).expect("a job on the card");
        assert_eq!(shown.info.job_id, jobs[3].info.job_id);
        // Nothing proving there: the job being fulfilled, before the one already done.
        let shown = card_job(&jobs[..3], card).expect("a job on the card");
        assert_eq!(shown.info.job_id, jobs[1].info.job_id);
        // Another card's job, or one not yet on any card, is never shown.
        assert!(card_job(&jobs[4..], card).is_none());
        assert!(card_job(&jobs, "").is_none());
    }

    /// The GPU table names the zkVM of the job on each card (an idle card shows "—"), and the
    /// Name column is as wide as the vendor tag and the card's short name, no wider.
    #[test]
    fn the_table_shows_each_cards_zkvm_and_a_short_name() {
        use ratatui::{backend::TestBackend, Terminal};
        let card = |bus: &str, name: &str| crate::hardware::GpuInfo {
            index: 0,
            name: name.into(),
            vendor: GpuVendor::Nvidia,
            pci_id: String::new(),
            pci_bus_id: bus.into(),
            gpu_clock_mhz: 0,
            mem_clock_mhz: 0,
            gpu_usage_percent: 0,
            mem_usage_percent: 0,
            vram_used_bytes: 0,
            vram_total_bytes: 0,
            temp_edge_c: None,
            temp_junction_c: None,
            temp_mem_c: None,
            fan_rpm: 0,
            fan_max_rpm: 0,
            power_watts: 0.0,
            power_cap_watts: 0.0,
            voltage_mv: 0,
            pcie_speed: String::new(),
            pcie_width: 0,
            vbios: String::new(),
            throttle_reasons: Vec::new(),
        };
        let mut state = MinerState::default();
        state.hardware.gpus = vec![
            card("0000:01:00.0", "NVIDIA GeForce RTX 5090"),
            card("0000:03:00.0", "NVIDIA GeForce RTX 4070"),
        ];
        // " NVDA " + " " + "RTX 5090".
        assert_eq!(name_column_width(&state.hardware.gpus), 15);
        let mut sp1 = job(
            1,
            Some("0000:01:00.0"),
            MinerJobStatus::Proving {
                progress: 0.4,
                elapsed_secs: 30,
            },
        );
        // As the miner sets it once the proof starts: the worker slot.
        sp1.prover_backend = "sp1:cuda:0".into();
        state.active_jobs = vec![sp1];
        // Before its proof system is recorded (a lock recovered after a restart): the slot's zkVM.
        assert_eq!(state.job_zkvm_text(&state.active_jobs[0]), "sp1");
        state.note_proof_system(
            alloy_primitives::B256::repeat_byte(1),
            zkminer_chain::auction::ProofSystem::Sp1Plonk,
        );
        // The longest name ("risc0:Groth16") and 4 more.
        assert_eq!(crate::state::proof_system_column_width(), 17);
        let mut term = Terminal::new(TestBackend::new(200, 50)).unwrap();
        term.draw(|f| render(f, f.area(), &state)).unwrap();
        let buf = term.backend().buffer().clone();
        let lines: Vec<String> = (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect();
        let row = |name: &str| {
            lines
                .iter()
                .find(|l| l.contains(name))
                .unwrap_or_else(|| panic!("no row for {name}: {lines:#?}"))
                .clone()
        };
        assert!(lines.iter().any(|l| l.contains("zkVM")), "{lines:#?}");
        assert!(!row("RTX 5090").contains("GeForce"));
        assert!(row("RTX 5090").contains("sp1:PLONK"));
        assert!(!row("RTX 5090").contains("sp1:cuda"));
        assert!(row("RTX 4070").contains("—"));
    }

    /// A card whose proof Windows is paging off it to make room for another program's memory says
    /// so in place of its progress bar, and that the proof is being stopped once it is; a card
    /// without a spill keeps its bar.
    #[test]
    fn the_row_says_when_a_proof_is_paged_off_its_card() {
        use ratatui::{backend::TestBackend, Terminal};
        let card = "0000:03:00.0";
        let mut state = MinerState::default();
        state.hardware.gpus = vec![crate::hardware::GpuInfo {
            index: 0,
            name: "RTX 4070".into(),
            vendor: GpuVendor::Nvidia,
            pci_id: String::new(),
            pci_bus_id: card.into(),
            gpu_clock_mhz: 0,
            mem_clock_mhz: 0,
            gpu_usage_percent: 0,
            mem_usage_percent: 0,
            vram_used_bytes: 0,
            vram_total_bytes: 0,
            temp_edge_c: None,
            temp_junction_c: None,
            temp_mem_c: None,
            fan_rpm: 0,
            fan_max_rpm: 0,
            power_watts: 0.0,
            power_cap_watts: 0.0,
            voltage_mv: 0,
            pcie_speed: String::new(),
            pcie_width: 0,
            vbios: String::new(),
            throttle_reasons: Vec::new(),
        }];
        state.active_jobs = vec![job(
            1,
            Some(card),
            MinerJobStatus::Proving {
                progress: 0.4,
                elapsed_secs: 30,
            },
        )];
        let screen = |state: &MinerState| {
            let mut term = Terminal::new(TestBackend::new(200, 50)).unwrap();
            term.draw(|f| render(f, f.area(), state)).unwrap();
            let buf = term.backend().buffer().clone();
            (0..buf.area.height)
                .map(|y| {
                    (0..buf.area.width)
                        .map(|x| buf[(x, y)].symbol())
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let shown = screen(&state);
        // No measurement or benchmark to estimate by in this state: the row says how long it has
        // been proving (the status's own fraction is no longer shown).
        assert!(shown.contains("proving 30s"), "{shown}");
        assert!(!shown.contains("paged to RAM"), "{shown}");
        state.gpu_spills.insert(
            card.to_string(),
            zkminer_prover::dispatcher::GpuSpill {
                evicted_mib: 9_866,
                stopping: false,
            },
        );
        let shown = screen(&state);
        assert!(shown.contains("⚠ 9.6 GiB paged to RAM"), "{shown}");
        assert!(!shown.contains("proving 30s"), "{shown}");
        state.gpu_spills.insert(
            card.to_string(),
            zkminer_prover::dispatcher::GpuSpill {
                evicted_mib: 9_866,
                stopping: true,
            },
        );
        assert!(screen(&state).contains("⚠ 9.6 GiB in RAM: stopping"));
        // Another card's spill is not this one's.
        state.gpu_spills.clear();
        state.gpu_spills.insert(
            "0000:01:00.0".to_string(),
            zkminer_prover::dispatcher::GpuSpill {
                evicted_mib: 9_866,
                stopping: false,
            },
        );
        assert!(screen(&state).contains("proving 30s"));
    }

    /// The Temp cell names the hottest VRAM sensor beside the core when there is one, and the name
    /// cell says why a card is throttled.
    #[test]
    fn the_row_shows_vram_heat_and_throttling() {
        let text = |line: Line<'static>| {
            line.spans
                .iter()
                .map(|s| s.content.to_string())
                .collect::<String>()
        };
        let mut gpu = crate::hardware::GpuInfo {
            index: 0,
            name: "Arc B580".into(),
            vendor: GpuVendor::Intel,
            pci_id: String::new(),
            pci_bus_id: "0000:08:0d.0".into(),
            gpu_clock_mhz: 0,
            mem_clock_mhz: 0,
            gpu_usage_percent: 0,
            mem_usage_percent: 0,
            vram_used_bytes: 0,
            vram_total_bytes: 0,
            temp_edge_c: Some(89.0),
            temp_junction_c: None,
            temp_mem_c: Some(94.4),
            fan_rpm: 0,
            fan_max_rpm: 0,
            power_watts: 0.0,
            power_cap_watts: 0.0,
            voltage_mv: 0,
            pcie_speed: String::new(),
            pcie_width: 0,
            vbios: String::new(),
            throttle_reasons: Vec::new(),
        };
        assert_eq!(text(temp_cell(&gpu)), "89° V94°");
        gpu.temp_mem_c = None;
        assert_eq!(text(temp_cell(&gpu)), "89°C");
        gpu.temp_edge_c = None;
        assert_eq!(text(temp_cell(&gpu)), "N/A");
        assert_eq!(throttle_marker(&[]), "");
        assert_eq!(
            throttle_marker(&["PL1".to_string(), "THERMAL".to_string()]),
            " ▼ PL1,THERMAL"
        );
    }
}

#[cfg(test)]
mod claims_line_tests {
    use super::*;
    use crate::state::ClaimOutlook;
    use ratatui::{backend::TestBackend, Terminal};

    fn rendered(state: &MinerState, w: u16, h: u16) -> String {
        let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| render(f, f.area(), state)).unwrap();
        let buf = t.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    /// The line an operator reads to learn why open work is not being claimed must be on the
    /// dashboard at the smallest supported size, held or not.
    #[test]
    fn the_dashboard_says_why_it_is_not_claiming() {
        let mut state = MinerState {
            claim_outlook: ClaimOutlook {
                held: None,
                declined: vec![("below the profit threshold".into(), 5)],
                claimed: 0,
                not_evaluated: 0,
                held_code: None,
            },
            ..MinerState::default()
        };
        let out = rendered(&state, 80, 24);
        assert!(out.contains("DECLINING"), "{out}");
        assert!(out.contains("5 below the profit threshold"), "{out}");
        state.claim_outlook = ClaimOutlook {
            held: Some("the startup benchmark is still running".into()),
            ..ClaimOutlook::default()
        };
        let out = rendered(&state, 80, 24);
        assert!(out.contains("HELD"), "{out}");
        assert!(out.contains("not claiming: the startup benchmark"), "{out}");
        let out = rendered(&MinerState::default(), 80, 24);
        assert!(
            out.contains("WAITING") && out.contains("waiting for jobs"),
            "{out}"
        );
    }

    /// Before the first read a panel is loading; once the RPC is lost it says so, and since when.
    #[test]
    fn a_lost_rpc_is_not_shown_as_loading() {
        use crate::state::ChainLink;
        use std::time::Duration;
        let mut state = MinerState::default();
        let at = |s: u64| Duration::from_secs(s);
        assert_eq!(
            no_data_text_at(&state, "stats", ChainLink::Down, at(5)),
            "Loading stats..."
        );
        assert_eq!(
            no_data_text_at(&state, "stats", ChainLink::Down, at(60)),
            "No data — RPC unreachable (no read has succeeded yet)"
        );
        let last = chrono::Utc::now() - chrono::Duration::seconds(300);
        state.last_refresh = Some(last);
        assert_eq!(
            no_data_text_at(&state, "stats", ChainLink::Down, at(600)),
            format!(
                "No data — RPC unreachable (last ok {})",
                crate::clock::local_hms(last)
            )
        );
        assert_eq!(
            no_data_text_at(&state, "stats", ChainLink::Up, at(600)),
            "Loading stats..."
        );
    }

    /// The Wallet & Staking panel has no badge of its own (the status bar has the one), and says
    /// "Free collateral".
    #[test]
    fn the_staking_panel_has_no_second_badge() {
        let state = MinerState {
            stake_info: Some(zkminer_chain::staking::StakeInfo {
                total_staked: 0,
                locked_collateral: 0,
                available_collateral: 0,
                unstake_amount: 0,
                unstake_request_time: 0,
                deposit_block: 0,
                read_block: None,
            }),
            last_refresh: Some(chrono::Utc::now()),
            ..MinerState::default()
        };
        let out = rendered(&state, 140, 40);
        assert!(out.contains("Free collateral"), "{out}");
        assert!(!out.contains("Liquid") && !out.contains("  UP  "), "{out}");
        assert!(!out.contains("RPC "), "the RPC is in the status bar: {out}");
    }

    /// With the readiness banner up too, both lines show and the panels below keep their places
    /// (the claims line shifted every panel down one row in the layout).
    #[test]
    fn the_claims_line_and_the_banner_both_show() {
        let mut state = MinerState::default();
        state.setup_status.checked = true; // not ready: no gas, no HEMI, no stake
        state.claim_outlook = ClaimOutlook {
            held: Some("the startup benchmark is still running".into()),
            ..ClaimOutlook::default()
        };
        let out = rendered(&state, 100, 30);
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].contains("NOT READY"), "{out}");
        assert!(lines[1].contains("HELD"), "{out}");
        assert!(out.contains("Recent Activity"), "{out}");
        assert!(out.contains("Wallet & Staking"), "{out}");
    }
}
