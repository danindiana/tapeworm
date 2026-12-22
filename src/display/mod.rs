//! Terminal table, chart, Graphviz DOT, and report formatting.

mod graph;
mod session;
mod table;

#[cfg(test)]
mod tests;

pub(crate) use graph::{print_dot, print_graph, print_stats, print_taint};
pub(crate) use session::{
    print_archetype_explain, print_archetypes, print_session_archetype_summary,
    print_session_timeline, print_sessions,
};
pub(crate) use table::{
    print_failure_chains, print_log, print_pipes, print_semantic_results, print_tools,
};

use crate::archetype::Archetype;
use chrono::{DateTime, Local, TimeZone};
use colored::Colorize;
use comfy_table::{Attribute, Cell, Color, Table};
use std::borrow::Cow;

/// UTF-8 safe character truncation: if `s` has more than `max_chars` Unicode
/// scalar values, returns the first `max_chars - 1` chars followed by `…`.
pub(super) fn truncate_chars(s: &str, max_chars: usize) -> Cow<'_, str> {
    if max_chars == 0 {
        return Cow::Borrowed("");
    }
    let mut iter = s.char_indices();
    if iter.nth(max_chars).is_none() {
        return Cow::Borrowed(s);
    }
    let cutoff = s
        .char_indices()
        .nth(max_chars - 1)
        .map(|(idx, _)| idx)
        .unwrap_or(s.len());
    Cow::Owned(format!("{}…", &s[..cutoff]))
}

/// UTF-8 safe prefix slice of up to `n` chars (e.g. 8-char session prefix).
pub(super) fn prefix_chars(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

pub(super) fn home_dir_str() -> String {
    dirs::home_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default()
}

/// Replace leading `$HOME` with `~`, respecting path boundaries (so `/home/alice2/x`
/// is never mangled into `~2/x`).
pub(super) fn shorten_cwd<'a>(cwd: &'a str, home: &str) -> Cow<'a, str> {
    if home.is_empty() {
        return Cow::Borrowed(cwd);
    }
    let home = home.trim_end_matches('/');
    if cwd == home {
        Cow::Borrowed("~")
    } else if let Some(rest) = cwd.strip_prefix(home) {
        if rest.starts_with('/') {
            Cow::Owned(format!("~{rest}"))
        } else {
            Cow::Borrowed(cwd)
        }
    } else {
        Cow::Borrowed(cwd)
    }
}

pub(super) fn exit_cell(exit_code: i64) -> Cell {
    if exit_code == 0 {
        Cell::new("0").fg(Color::Green)
    } else {
        Cell::new(exit_code.to_string()).fg(Color::Red)
    }
}

pub(super) fn new_table(headers: &[&str]) -> Table {
    let mut tbl = Table::new();
    tbl.set_header(
        headers
            .iter()
            .map(|h| Cell::new(*h).add_attribute(Attribute::Bold))
            .collect::<Vec<_>>(),
    );
    tbl
}

pub(super) fn fmt_local(unix: i64, fmt: &str) -> String {
    Local
        .timestamp_opt(unix, 0)
        .single()
        .map(|t| t.format(fmt).to_string())
        .unwrap_or_else(|| unix.to_string())
}

pub(super) fn fmt_local_from_iso(iso: &str) -> String {
    DateTime::parse_from_rfc3339(iso)
        .map(|dt| {
            dt.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|_| prefix_chars(iso, 19).to_string())
}

pub(super) fn archetype_colored(a: &Archetype, uppercase: bool) -> String {
    let text = match (a, uppercase) {
        (Archetype::Unknown, false) => "unknown",
        (Archetype::Burst, false) => "burst",
        (Archetype::Debugging, false) => "debugging",
        (Archetype::Focused, false) => "focused",
        (Archetype::Exploratory, false) => "exploratory",
        (Archetype::Unknown, true) => "UNKNOWN",
        (Archetype::Burst, true) => "BURST",
        (Archetype::Debugging, true) => "DEBUGGING",
        (Archetype::Focused, true) => "FOCUSED",
        (Archetype::Exploratory, true) => "EXPLORATORY",
    };
    match a {
        Archetype::Unknown => text.dimmed().to_string(),
        Archetype::Burst => text.cyan().bold().to_string(),
        Archetype::Debugging => text.red().bold().to_string(),
        Archetype::Focused => text.green().bold().to_string(),
        Archetype::Exploratory => text.yellow().bold().to_string(),
    }
}

/// Format a gap in milliseconds as a human-readable string: "4.2s", "2m3s".
pub(super) fn fmt_gap(ms: i64) -> String {
    let ms = ms.max(0);
    if ms < 1_000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else if ms < 3_600_000 {
        format!("{}m{}s", ms / 60_000, (ms % 60_000) / 1000)
    } else {
        format!("{}h{}m", ms / 3_600_000, (ms % 3_600_000) / 60_000)
    }
}

pub(super) fn fmt_duration(secs: i64) -> String {
    let secs = secs.max(0);
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    }
}
