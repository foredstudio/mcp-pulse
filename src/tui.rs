//! Live terminal TUI dashboard (`mcp-pulse top`) built with `ratatui` and `crossterm`.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table};
use ratatui::{Frame, Terminal};

use crate::error::PulseError;
use crate::metrics::{AuditEvent, EventStatus, StatsSummary};

/// Interactive filter for the live TUI event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiFilter {
    All,
    Blocked,
    Redacted,
    Errors,
}

impl TuiFilter {
    fn next(self) -> Self {
        match self {
            Self::All => Self::Blocked,
            Self::Blocked => Self::Redacted,
            Self::Redacted => Self::Errors,
            Self::Errors => Self::All,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::Blocked => "BLOCKED",
            Self::Redacted => "REDACTED",
            Self::Errors => "ERRORS",
        }
    }

    fn matches(self, status: EventStatus) -> bool {
        match self {
            Self::All => true,
            Self::Blocked => status == EventStatus::Blocked,
            Self::Redacted => status == EventStatus::Redacted,
            Self::Errors => status == EventStatus::Error,
        }
    }
}

/// Snapshot of state rendered by the `mcp-pulse top` TUI.
pub struct TuiState {
    pub source_label: String,
    pub events: Vec<AuditEvent>,
    pub summary: StatsSummary,
    pub filter: TuiFilter,
    pub scroll: usize,
}

impl TuiState {
    /// Build `TuiState` from a list of parsed `AuditEvent`s.
    pub fn from_events(source_label: String, events: Vec<AuditEvent>) -> Self {
        let summary = StatsSummary::from_events(&events);
        Self {
            source_label,
            events,
            summary,
            filter: TuiFilter::All,
            scroll: 0,
        }
    }

    /// Reload all events from the JSONL file on disk.
    pub fn reload_from_file(&mut self, path: &Path) -> Result<(), PulseError> {
        let file = File::open(path).map_err(|source| PulseError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        let reader = BufReader::new(file);
        let mut parsed = Vec::new();
        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(ev) = serde_json::from_str::<AuditEvent>(trimmed) {
                parsed.push(ev);
            }
        }
        self.summary = StatsSummary::from_events(&parsed);
        self.events = parsed;
        Ok(())
    }
}

/// Render the `mcp-pulse top` dashboard onto a `ratatui` frame.
pub fn draw_dashboard(frame: &mut Frame, state: &TuiState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Percentage(45),
            Constraint::Min(8),
        ])
        .split(frame.area());

    let s = &state.summary;
    let header_lines = vec![
        Line::from(vec![
            Span::styled(
                " mcp-pulse top ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!("  {}  ", state.source_label)),
            Span::styled(
                format!("[Filter: {}]", state.filter.label()),
                Style::default().fg(Color::Yellow),
            ),
            Span::raw("   (q: quit | f: filter | j/k: scroll)"),
        ]),
        Line::from(vec![
            Span::raw(format!(
                " Events: {}  Tools: {}  ",
                s.total_events, s.tool_calls
            )),
            Span::styled(
                format!("Allowed: {}  ", s.allowed),
                Style::default().fg(Color::Green),
            ),
            Span::styled(
                format!("Blocked: {}  ", s.blocked),
                Style::default().fg(Color::Red),
            ),
            Span::styled(
                format!(
                    "Redacted: {} ({} secrets)  ",
                    s.redacted, s.total_redactions
                ),
                Style::default().fg(Color::Yellow),
            ),
            Span::styled(
                format!("Errors: {}", s.errors),
                Style::default().fg(Color::Magenta),
            ),
        ]),
        Line::from(format!(
            " Latency (ms): p50={:.2}  p95={:.2}  max={:.2}   |   Traffic: {} B in / {} B out",
            s.p50_ms, s.p95_ms, s.max_ms, s.total_request_bytes, s.total_response_bytes
        )),
    ];

    let header = Paragraph::new(header_lines)
        .block(Block::default().borders(Borders::ALL).title("Overview"));
    frame.render_widget(header, chunks[0]);

    // Tool breakdown table
    let tool_rows: Vec<Row> = s
        .tools
        .iter()
        .map(|t| {
            Row::new(vec![
                Cell::from(t.tool.clone()),
                Cell::from(t.calls.to_string()),
                Cell::from(t.blocked.to_string()).style(if t.blocked > 0 {
                    Style::default().fg(Color::Red)
                } else {
                    Style::default()
                }),
                Cell::from(t.redacted.to_string()).style(if t.redacted > 0 {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default()
                }),
                Cell::from(format!("{:.2}", t.p50_ms)),
                Cell::from(format!("{:.2}", t.p95_ms)),
                Cell::from(format!("{:.2}", t.max_ms)),
            ])
        })
        .collect();

    let tool_table = Table::new(
        tool_rows,
        [
            Constraint::Percentage(34),
            Constraint::Length(8),
            Constraint::Length(9),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
        ],
    )
    .header(
        Row::new([
            "TOOL", "CALLS", "BLOCKED", "REDACTED", "P50(ms)", "P95(ms)", "MAX(ms)",
        ])
        .style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("Tool Breakdown"),
    );
    frame.render_widget(tool_table, chunks[1]);

    // Recent events stream (newest first)
    let filtered: Vec<&AuditEvent> = state
        .events
        .iter()
        .rev()
        .filter(|e| state.filter.matches(e.status))
        .skip(state.scroll)
        .take(50)
        .collect();

    let event_lines: Vec<Line> = filtered
        .into_iter()
        .map(|ev| {
            let color = match ev.status {
                EventStatus::Allowed => Color::Green,
                EventStatus::Blocked => Color::Red,
                EventStatus::Redacted => Color::Yellow,
                EventStatus::AuditViolation => Color::LightYellow,
                EventStatus::Error => Color::Magenta,
            };
            Line::from(Span::styled(
                ev.format_compact_line(),
                Style::default().fg(color),
            ))
        })
        .collect();

    let events_widget = Paragraph::new(event_lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Live Audit Events"),
    );
    frame.render_widget(events_widget, chunks[2]);
}

/// Launch the interactive `mcp-pulse top` TUI dashboard, refreshing from `audit_log` every 250ms.
pub fn run_tui(audit_log: &Path) -> Result<(), PulseError> {
    let mut state = TuiState::from_events(audit_log.display().to_string(), Vec::new());
    state.reload_from_file(audit_log)?;

    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let refresh_interval = Duration::from_millis(250);
    let mut last_refresh = Instant::now();

    let result = loop {
        if let Err(err) = terminal.draw(|f| draw_dashboard(f, &state)) {
            break Err(PulseError::Io(err));
        }

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break Ok(()),
                    KeyCode::Char('f') => {
                        state.filter = state.filter.next();
                        state.scroll = 0;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        state.scroll = state.scroll.saturating_add(1);
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        state.scroll = state.scroll.saturating_sub(1);
                    }
                    _ => {}
                }
            }
        }

        if last_refresh.elapsed() >= refresh_interval {
            let _ = state.reload_from_file(audit_log);
            last_refresh = Instant::now();
        }
    };

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[test]
    fn renders_dashboard_cleanly_on_test_backend() {
        let events = vec![
            AuditEvent {
                timestamp: "2026-11-29T00:00:00.000Z".to_owned(),
                request_id: Some("1".to_owned()),
                method: "tools/call".to_owned(),
                tool: Some("fs_read".to_owned()),
                status: EventStatus::Allowed,
                latency_us: 850,
                request_bytes: 100,
                response_bytes: 250,
                redaction_count: 0,
                redacted_rules: Vec::new(),
                reason: None,
            },
            AuditEvent {
                timestamp: "2026-11-29T00:00:01.000Z".to_owned(),
                request_id: Some("2".to_owned()),
                method: "tools/call".to_owned(),
                tool: Some("shell_exec".to_owned()),
                status: EventStatus::Blocked,
                latency_us: 40,
                request_bytes: 120,
                response_bytes: 110,
                redaction_count: 0,
                redacted_rules: Vec::new(),
                reason: Some("deny_tools:shell_*".to_owned()),
            },
        ];

        let state = TuiState::from_events("audit.jsonl".to_owned(), events);
        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        terminal
            .draw(|f| draw_dashboard(f, &state))
            .expect("draw dashboard");

        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(rendered.contains("mcp-pulse top"));
        assert!(rendered.contains("fs_read"));
        assert!(rendered.contains("shell_exec"));
        assert!(rendered.contains("Blocked: 1"));
    }
}
