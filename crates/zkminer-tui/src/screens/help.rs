//! The `?` overlay (the current tab's keys and a short glossary), and the question a benchmark asks
//! while proofs are in flight. Both are drawn over whatever tab is open.

use ratatui::{
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Wrap},
    Frame,
};

use crate::state::{MinerState, Screen};
use crate::theme;

/// The keys every tab has.
const GLOBAL_KEYS: &[(&str, &str)] = &[
    ("1-7", "switch tab"),
    ("p", "pause / resume claiming"),
    (
        "A",
        "acknowledge the PAGE banner (zkminer status counts them acknowledged too)",
    ),
    ("T", "next colour theme (kept in ~/.zkminer/tui.toml)"),
    ("q", "quit (asks how to stop while jobs are held)"),
    ("?", "this help; any key closes it"),
];

/// The current tab's own keys.
fn tab_keys(screen: Screen) -> &'static [(&'static str, &'static str)] {
    match screen {
        Screen::Dashboard => &[],
        Screen::Jobs => &[("j/k", "move"), ("Enter", "open the job's detail")],
        Screen::JobDetail => &[("2", "back to the job list")],
        Screen::Wallet => &[(
            "s",
            "stake the amount shown (s, then y to confirm; it is sent once no fulfil or release \
             is being sent; staked HEMI comes back only 7 days after an unstake)",
        )],
        Screen::Benchmark => &[
            ("j/k", "select a GPU"),
            (
                "b",
                "measure every GPU once (new claims are held while it runs; asks first if proofs \
                 are in flight)",
            ),
        ],
        Screen::Logs => &[
            ("j/k", "scroll"),
            ("/", "filter: type, Enter keeps it, Esc clears it"),
        ],
        Screen::Settings => &[
            ("Tab", "next section"),
            ("j/k", "row"),
            ("h/l", "adjust / column"),
            ("Space", "toggle"),
        ],
        Screen::Setup => &[
            ("j/k", "step"),
            ("s", "stake (then y to confirm)"),
            ("Esc", "close"),
        ],
    }
}

/// Terms the dashboard uses.
const GLOSSARY: &[(&str, &str)] = &[
    (
        "po2",
        "a risc0 job's segment size, as a power of two (po2 20 = 2^20 cycles per segment)",
    ),
    (
        "MzkOP/s",
        "a card's benchmark score: millions of zk operations a second (SP1 and RISC Zero blended)",
    ),
    ("zkOP/W", "that score per watt the card drew"),
    (
        "bps",
        "basis points: 1/100 of a percent (15000 bps of collateral = 150% of the price)",
    ),
    (
        "free collateral",
        "stake not locked behind a claim: what new claims can lock",
    ),
    (
        "slots fundable",
        "how many cards' jobs the free collateral can lock at once",
    ),
    (
        "sim",
        "a zkVM with no prover worker: its jobs are simulated, never claimed",
    ),
];

fn key_line(key: &str, text: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!(" {:>9} ", format!("[{key}]")),
            theme::accent().add_modifier(Modifier::BOLD),
        ),
        Span::styled(text.to_string(), Style::default().fg(theme::text())),
    ])
}

fn term_line(term: &str, text: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!(" {term:>15}: "), theme::bold()),
        Span::styled(text.to_string(), Style::default().fg(theme::text())),
    ])
}

/// The overlay's lines for `screen`.
pub(crate) fn help_lines(screen: Screen) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(Span::styled(
        format!(" {} keys", screen.title()),
        theme::title(),
    ))];
    for (k, t) in tab_keys(screen).iter().chain(GLOBAL_KEYS) {
        lines.push(key_line(k, t));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(" Glossary", theme::title())));
    for (k, t) in GLOSSARY {
        lines.push(term_line(k, t));
    }
    lines
}

/// A box of `w` x `h` centred in `area`, clipped to it.
fn centred(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

fn boxed(f: &mut Frame, area: Rect, title: &str, lines: Vec<Line<'static>>, extra_rows: u16) {
    let width = area.width.saturating_sub(4).min(100);
    let height = lines.len() as u16 + 2 + extra_rows;
    let rect = centred(area, width, height);
    f.render_widget(Clear, rect);
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(theme::border_type())
                .border_style(theme::border())
                .title(Span::styled(
                    title.to_string(),
                    theme::title().add_modifier(Modifier::BOLD),
                ))
                .style(theme::canvas()),
        ),
        rect,
    );
}

/// The `?` overlay.
pub fn render(f: &mut Frame, area: Rect, state: &MinerState) {
    // Room for a few wrapped glossary lines on a narrow terminal.
    boxed(f, area, " Help ", help_lines(state.current_screen), 4);
}

/// The question `[b]` asks while proofs are in flight.
pub fn render_benchmark_question(f: &mut Frame, area: Rect, state: &MinerState) {
    let n = state.proofs_in_flight();
    let lines = vec![
        Line::from(Span::styled(
            format!(
                " {n} proof(s) in flight. A benchmark needs the cards: beside a proof it slows it \
                 and measures the card wrong."
            ),
            Style::default().fg(theme::text()),
        )),
        Line::from(""),
        key_line(
            "Enter",
            "hold new claims, and start when the proofs in flight finish (held jobs continue)",
        ),
        key_line("Esc", "cancel"),
    ];
    boxed(f, area, " Benchmark ", lines, 2);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every tab's help names its own keys, the global ones and the glossary's terms.
    #[test]
    fn help_names_the_tabs_keys_and_the_glossary() {
        let text = |screen| {
            help_lines(screen)
                .iter()
                .map(|l| l.to_string())
                .collect::<Vec<_>>()
                .join("\n")
        };
        for screen in Screen::all() {
            let t = text(*screen);
            for want in [
                "acknowledge",
                "po2",
                "MzkOP/s",
                "zkOP/W",
                "bps",
                "free collateral",
                "slots fundable",
                "sim",
            ] {
                assert!(t.contains(want), "{screen:?}: {want}\n{t}");
            }
        }
        assert!(text(Screen::Logs).contains("filter"));
        assert!(text(Screen::Benchmark).contains("measure every GPU once"));
        assert!(text(Screen::Wallet).contains("[s]"));
        assert!(text(Screen::Wallet).contains("7 days after an unstake"));
    }
}
