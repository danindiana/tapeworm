//! Terminal table, chart, Graphviz DOT, and report formatting.

use crate::archetype::{
    Archetype, BaselineStats, Classification, SessionFeatures, BURST_MAX_GAP_MS, BURST_MIN_CMDS,
    DEBUGGING_FAILURE_RATE, EXPLORATORY_MIN_UNIQUE_TOOLS, FOCUSED_MAX_ENTROPY, MIN_CMDS,
};
use crate::db::{SessionSummary, ToolEdge};
use crate::record::CommandRecord;
use crate::taint::{TaintLabel, TaintedPipeline};
use chrono::{DateTime, Local, TimeZone};
use colored::Colorize;
use comfy_table::{Attribute, Cell, Color, Table};
use std::borrow::Cow;

// --- Shared formatting helpers ---

/// UTF-8 safe character truncation: if `s` has more than `max_chars` Unicode
/// scalar values, returns the first `max_chars - 1` chars followed by `…`.
fn truncate_chars(s: &str, max_chars: usize) -> Cow<'_, str> {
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
fn prefix_chars(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

fn home_dir_str() -> String {
    dirs::home_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default()
}

/// Replace leading `$HOME` with `~`, respecting path boundaries (so `/home/alice2/x`
/// is never mangled into `~2/x`).
fn shorten_cwd<'a>(cwd: &'a str, home: &str) -> Cow<'a, str> {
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

fn exit_cell(exit_code: i64) -> Cell {
    if exit_code == 0 {
        Cell::new("0").fg(Color::Green)
    } else {
        Cell::new(exit_code.to_string()).fg(Color::Red)
    }
}

fn new_table(headers: &[&str]) -> Table {
    let mut tbl = Table::new();
    tbl.set_header(
        headers
            .iter()
            .map(|h| Cell::new(*h).add_attribute(Attribute::Bold))
            .collect::<Vec<_>>(),
    );
    tbl
}

fn fmt_local(unix: i64, fmt: &str) -> String {
    Local
        .timestamp_opt(unix, 0)
        .single()
        .map(|t| t.format(fmt).to_string())
        .unwrap_or_else(|| unix.to_string())
}

fn fmt_local_from_iso(iso: &str) -> String {
    DateTime::parse_from_rfc3339(iso)
        .map(|dt| {
            dt.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|_| prefix_chars(iso, 19).to_string())
}

fn archetype_colored(a: &Archetype, uppercase: bool) -> String {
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
fn fmt_gap(ms: i64) -> String {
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

fn fmt_duration(secs: i64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    }
}

// --- Public display views ---

pub fn print_log(records: &[CommandRecord]) {
    if records.is_empty() {
        println!("{}", "No records found.".yellow());
        return;
    }

    let mut table = new_table(&["Time", "Exit", "ms", "Dir", "Command"]);
    let home = home_dir_str();

    for r in records {
        let ts = fmt_local(r.timestamp_unix, "%Y-%m-%d %H:%M:%S");
        table.add_row(vec![
            Cell::new(ts),
            exit_cell(r.exit_code),
            Cell::new(r.duration_ms.to_string()),
            Cell::new(shorten_cwd(&r.cwd, &home)),
            Cell::new(truncate_chars(&r.command, 80)),
        ]);
    }

    println!("{table}");
}

pub fn print_stats(total: i64, avg_ms: f64, top_cmds: &[(String, i64)], hourly: &[(i64, i64)]) {
    println!("{}", "=== tapeworm stats ===".bold().cyan());
    println!("Total commands recorded : {}", total.to_string().yellow());
    println!("Average duration        : {:.1} ms", avg_ms);
    println!();

    println!("{}", "Top commands:".bold());
    let mut tbl = new_table(&["#", "Count", "Command"]);
    for (i, (cmd, cnt)) in top_cmds.iter().enumerate() {
        tbl.add_row(vec![
            Cell::new((i + 1).to_string()),
            Cell::new(cnt.to_string()).fg(Color::Yellow),
            Cell::new(truncate_chars(cmd, 60)),
        ]);
    }
    println!("{tbl}");
    println!();

    println!("{}", "Activity by hour (local):".bold());
    let max_count = hourly.iter().map(|(_, c)| *c).max().unwrap_or(1).max(1);
    for h in 0i64..24 {
        let count = hourly
            .iter()
            .find(|(hr, _)| *hr == h)
            .map(|(_, c)| *c)
            .unwrap_or(0);
        let bar_len = ((count as f64 / max_count as f64) * 40.0) as usize;
        let bar = "#".repeat(bar_len);
        println!("{:02}:00  {:>5}  {}", h, count, bar.green());
    }
}

pub fn print_sessions(sessions: &[SessionSummary]) {
    if sessions.is_empty() {
        println!("{}", "No sessions recorded yet.".yellow());
        return;
    }
    println!("{}", "=== sessions ===".bold().cyan());
    let mut tbl = new_table(&["Session", "Started", "Duration", "Cmds", "Fails", "Shell"]);
    for s in sessions {
        let started = fmt_local(s.start_unix, "%Y-%m-%d %H:%M");
        let wall_secs = (s.end_unix - s.start_unix).max(0);
        let fail_cell = if s.failure_count > 0 {
            Cell::new(s.failure_count.to_string()).fg(Color::Red)
        } else {
            Cell::new("0").fg(Color::Green)
        };
        tbl.add_row(vec![
            Cell::new(prefix_chars(&s.session_id, 8)),
            Cell::new(started),
            Cell::new(fmt_duration(wall_secs)),
            Cell::new(s.cmd_count.to_string()).fg(Color::Yellow),
            fail_cell,
            Cell::new(&s.shell),
        ]);
    }
    println!("{tbl}");
}

pub fn print_session_timeline(session_id: &str, records: &[CommandRecord]) {
    if records.is_empty() {
        println!("{}", "No commands found for that session.".yellow());
        return;
    }
    println!(
        "{} {}",
        "=== session".bold().cyan(),
        prefix_chars(session_id, 8).cyan().bold()
    );
    let home = home_dir_str();
    let mut tbl = new_table(&["#", "Time", "Exit", "dur", "gap", "Dir", "Command"]);
    for (i, r) in records.iter().enumerate() {
        let ts = fmt_local(r.timestamp_unix, "%H:%M:%S");
        let gap_cell = if r.gap_ms == 0 {
            Cell::new("-").fg(Color::DarkGrey)
        } else if r.gap_ms >= 300_000 {
            Cell::new(fmt_gap(r.gap_ms)).fg(Color::Red)
        } else if r.gap_ms >= 60_000 {
            Cell::new(fmt_gap(r.gap_ms)).fg(Color::Yellow)
        } else {
            Cell::new(fmt_gap(r.gap_ms)).fg(Color::DarkGrey)
        };
        tbl.add_row(vec![
            Cell::new((i + 1).to_string()),
            Cell::new(ts),
            exit_cell(r.exit_code),
            Cell::new(r.duration_ms.to_string()),
            gap_cell,
            Cell::new(shorten_cwd(&r.cwd, &home)),
            Cell::new(truncate_chars(&r.command, 70)),
        ]);
    }
    println!("{tbl}");
    print_gap_histogram(records);
}

pub fn print_failure_chains(pairs: &[(CommandRecord, CommandRecord)]) {
    if pairs.is_empty() {
        println!("{}", "No failure chains found.".yellow());
        return;
    }
    println!(
        "{}",
        "=== failure chains (failed → next command) ==="
            .bold()
            .cyan()
    );
    let home = home_dir_str();
    let mut tbl = new_table(&["Failed command", "Exit", "Dir", "→ Next command"]);
    for (failed, next) in pairs {
        tbl.add_row(vec![
            Cell::new(truncate_chars(&failed.command, 50)).fg(Color::Red),
            Cell::new(failed.exit_code.to_string()).fg(Color::Red),
            Cell::new(shorten_cwd(&failed.cwd, &home)),
            Cell::new(truncate_chars(&next.command, 50)).fg(Color::Cyan),
        ]);
    }
    println!("{tbl}");
}

/// Horizontal bar chart of gap_ms bucket distribution for a session.
fn print_gap_histogram(records: &[CommandRecord]) {
    let gaps: Vec<i64> = records
        .iter()
        .filter(|r| r.gap_ms > 0)
        .map(|r| r.gap_ms)
        .collect();
    if gaps.is_empty() {
        return;
    }

    const BUCKETS: &[(&str, i64, i64)] = &[
        ("<1s", 0, 1_000),
        ("1-5s", 1_000, 5_000),
        ("5-30s", 5_000, 30_000),
        ("30-60s", 30_000, 60_000),
        ("1-5m", 60_000, 300_000),
        (">5m", 300_000, i64::MAX),
    ];

    let counts: Vec<usize> = BUCKETS
        .iter()
        .map(|(_, lo, hi)| gaps.iter().filter(|&&g| g >= *lo && g < *hi).count())
        .collect();
    let max = counts.iter().copied().max().unwrap_or(1).max(1);

    println!("{}", "  gap distribution:".dimmed());
    for (i, (label, _, _)) in BUCKETS.iter().enumerate() {
        let n = counts[i];
        let bar_len = if n > 0 { (n * 24 / max).max(1) } else { 0 };
        let bar = "▪".repeat(bar_len);
        println!(
            "  {:>6}  {:>3}  {}",
            label.dimmed(),
            n.to_string().dimmed(),
            if n > 0 {
                bar.yellow().to_string()
            } else {
                String::new()
            }
        );
    }
    println!();
}

pub fn print_semantic_results(records: &[CommandRecord], scores: &[(i64, f32)]) {
    if records.is_empty() {
        println!("{}", "No matching commands found.".yellow());
        return;
    }

    let home = home_dir_str();
    let mut table = new_table(&["Sim", "Time", "Exit", "Dir", "Command"]);

    for r in records {
        let score =
            r.id.and_then(|id| scores.iter().find(|(sid, _)| *sid == id))
                .map(|(_, s)| *s)
                .unwrap_or(0.0);

        let sim_pct = (score.max(0.0) * 100.0).round() as u32;
        let sim_cell = if sim_pct >= 80 {
            Cell::new(format!("{sim_pct}%")).fg(Color::Green)
        } else if sim_pct >= 60 {
            Cell::new(format!("{sim_pct}%")).fg(Color::Yellow)
        } else {
            Cell::new(format!("{sim_pct}%")).fg(Color::DarkGrey)
        };

        let ts = fmt_local(r.timestamp_unix, "%Y-%m-%d %H:%M:%S");
        table.add_row(vec![
            sim_cell,
            Cell::new(ts),
            exit_cell(r.exit_code),
            Cell::new(shorten_cwd(&r.cwd, &home)),
            Cell::new(truncate_chars(&r.command, 80)),
        ]);
    }

    println!("{table}");
}

pub fn print_tools(top_tools: &[(String, i64)]) {
    if top_tools.is_empty() {
        println!(
            "{}",
            "No pipeline step data yet. Run some commands first.".yellow()
        );
        return;
    }
    println!(
        "{}",
        "=== top tools (by pipeline step frequency) ==="
            .bold()
            .cyan()
    );
    let mut tbl = new_table(&["#", "Count", "Tool", ""]);
    let max = top_tools.first().map(|(_, c)| *c).unwrap_or(1).max(1);
    for (i, (tool, cnt)) in top_tools.iter().enumerate() {
        let bar_len = ((*cnt as f64 / max as f64) * 30.0) as usize;
        tbl.add_row(vec![
            Cell::new((i + 1).to_string()),
            Cell::new(cnt.to_string()).fg(Color::Yellow),
            Cell::new(tool),
            Cell::new("#".repeat(bar_len)).fg(Color::Green),
        ]);
    }
    println!("{tbl}");
}

pub fn print_pipes(patterns: &[(String, i64)], bigrams: &[(String, String, i64)]) {
    println!("{}", "=== top pipeline patterns ===".bold().cyan());
    if patterns.is_empty() {
        println!("{}", "No multi-step pipelines recorded yet.".yellow());
    } else {
        let mut tbl = new_table(&["#", "Count", "Pipeline"]);
        for (i, (pat, cnt)) in patterns.iter().enumerate() {
            tbl.add_row(vec![
                Cell::new((i + 1).to_string()),
                Cell::new(cnt.to_string()).fg(Color::Yellow),
                Cell::new(truncate_chars(pat, 70)).fg(Color::Cyan),
            ]);
        }
        println!("{tbl}");
    }

    println!();
    println!("{}", "=== top pipe bigrams  (A | B) ===".bold().cyan());
    if bigrams.is_empty() {
        println!("{}", "No pipe bigrams recorded yet.".yellow());
    } else {
        let mut tbl = new_table(&["#", "Count", "From", "→", "To"]);
        for (i, (from, to, cnt)) in bigrams.iter().enumerate() {
            tbl.add_row(vec![
                Cell::new((i + 1).to_string()),
                Cell::new(cnt.to_string()).fg(Color::Yellow),
                Cell::new(from).fg(Color::Green),
                Cell::new("→"),
                Cell::new(to).fg(Color::Green),
            ]);
        }
        println!("{tbl}");
    }
}

/// Session archetype classification table.
pub fn print_archetypes(
    pairs: &[(SessionFeatures, Classification)],
    baseline: Option<&BaselineStats>,
) {
    println!("{}", "=== session archetypes ===".bold().cyan());
    if pairs.is_empty() {
        println!("{}", "No sessions recorded yet.".yellow());
        return;
    }

    let mut tbl = new_table(&[
        "Session",
        "Started",
        "Shell",
        "Cmds",
        "Archetype",
        "fail%",
        "gap̄",
        "entropy",
        "flags",
    ]);

    for (f, c) in pairs {
        let started = fmt_local(f.start_unix, "%Y-%m-%d %H:%M");
        let archetype_cell = match &c.archetype {
            Archetype::Unknown => Cell::new("unknown").fg(Color::DarkGrey),
            Archetype::Burst => Cell::new("burst").fg(Color::Cyan),
            Archetype::Debugging => Cell::new("debugging").fg(Color::Red),
            Archetype::Focused => Cell::new("focused").fg(Color::Green),
            Archetype::Exploratory => Cell::new("exploratory").fg(Color::Yellow),
        };

        let fail_pct = format!("{:.0}%", f.failure_rate * 100.0);
        let fail_cell = if f.failure_rate > DEBUGGING_FAILURE_RATE {
            Cell::new(fail_pct).fg(Color::Red)
        } else if f.failure_rate > 0.1 {
            Cell::new(fail_pct).fg(Color::Yellow)
        } else {
            Cell::new(fail_pct).fg(Color::Green)
        };

        let gap_display = if f.mean_gap_ms > 0.0 {
            fmt_gap(f.mean_gap_ms as i64)
        } else {
            "-".to_string()
        };

        let entropy_display = match f.tool_entropy {
            Some(ent) => format!("{ent:.2}"),
            None => "-".to_string(),
        };

        let mut flag_parts: Vec<String> = Vec::new();
        if c.interrupted {
            flag_parts.push("⚠ interrupted".to_string());
        }
        if let Some(b) = baseline {
            if b.failure_outlier(f.failure_rate) {
                flag_parts.push(
                    if f.failure_rate > b.failure_mean {
                        "↑fail"
                    } else {
                        "↓fail"
                    }
                    .to_string(),
                );
            }
            if b.gap_outlier(f.mean_gap_ms) {
                flag_parts.push(
                    if f.mean_gap_ms > b.gap_mean {
                        "↑gap"
                    } else {
                        "↓gap"
                    }
                    .to_string(),
                );
            }
            if b.entropy_outlier(f.tool_entropy) {
                let ent = f.tool_entropy.unwrap_or(0.0);
                flag_parts.push(
                    if ent > b.entropy_mean {
                        "↑ent"
                    } else {
                        "↓ent"
                    }
                    .to_string(),
                );
            }
        }

        tbl.add_row(vec![
            Cell::new(prefix_chars(&f.session_id, 8)),
            Cell::new(started),
            Cell::new(&f.shell).fg(Color::DarkGrey),
            Cell::new(f.cmd_count.to_string()).fg(Color::Yellow),
            archetype_cell,
            fail_cell,
            Cell::new(gap_display).fg(Color::DarkGrey),
            Cell::new(entropy_display).fg(Color::DarkGrey),
            Cell::new(flag_parts.join(" ")).fg(Color::Red),
        ]);
    }
    println!("{tbl}");
    let mut legend =
        "  burst=fast gaps  debugging=high fail  focused=low entropy  exploratory=high entropy"
            .to_string();
    if baseline.is_some() {
        legend.push_str("  ↑↓=2σ outlier");
    }
    println!("{}", legend.dimmed());
}

/// Detailed classification explanation for a single session.
pub fn print_archetype_explain(f: &SessionFeatures, c: &Classification) {
    let sid_short = prefix_chars(&f.session_id, 8);
    println!(
        "{} {}",
        "=== archetype explain:".bold().cyan(),
        sid_short.cyan().bold()
    );

    let started = fmt_local(f.start_unix, "%Y-%m-%d %H:%M");
    println!(
        "  session {}   started {}   shell {}   commands {}",
        sid_short.dimmed(),
        started.dimmed(),
        f.shell.dimmed(),
        f.cmd_count.to_string().yellow()
    );
    if c.interrupted {
        println!(
            "  {}",
            "⚠  session was interrupted (gap ≥ 5 min)".truecolor(255, 165, 0)
        );
    }
    println!();

    // Feature summary
    println!("{}", "Features:".bold());
    println!(
        "  {:<16} {}",
        "cmd_count".dimmed(),
        f.cmd_count.to_string().yellow()
    );
    println!(
        "  {:<16} {}",
        "failure_rate".dimmed(),
        format!("{:.1}%", f.failure_rate * 100.0).yellow()
    );
    let gap_str = if f.mean_gap_ms > 0.0 {
        fmt_gap(f.mean_gap_ms as i64)
    } else {
        "-".to_string()
    };
    let cv_suffix = if f.mean_gap_ms > 0.0 {
        format!("  cv: {:.2}", f.gap_cv)
    } else {
        String::new()
    };
    println!(
        "  {:<16} {}  (max: {}{})",
        "mean_gap".dimmed(),
        gap_str.yellow(),
        fmt_gap(f.max_gap_ms).dimmed(),
        cv_suffix.dimmed()
    );
    let ent_str = match f.tool_entropy {
        Some(ent) => format!("{ent:.3}  (unique tools: {})", f.unique_tools),
        None => "-  (no pipeline steps)".to_string(),
    };
    println!("  {:<16} {}", "tool_entropy".dimmed(), ent_str.yellow());
    println!();

    // Decision path — mirrors archetype::classify() with shared constants
    println!("{}", "Decision path:".bold());

    let gate1_pass = f.cmd_count >= MIN_CMDS;
    println!(
        "  {} cmd_count ≥ {MIN_CMDS}?           {}  →  {}",
        if gate1_pass {
            "✓".green()
        } else {
            "✗".red()
        },
        format!("{} ≥ {MIN_CMDS}", f.cmd_count).dimmed(),
        if gate1_pass {
            "continue".dimmed()
        } else {
            "UNKNOWN  ◀".red().bold()
        }
    );
    if !gate1_pass {
        println!();
        println!("  {}", "Classification: UNKNOWN  (too few commands)".bold());
        return;
    }

    let fail_thresh_pct = DEBUGGING_FAILURE_RATE * 100.0;
    let gate2_fire = f.failure_rate > DEBUGGING_FAILURE_RATE;
    println!(
        "  {} failure_rate > {fail_thresh_pct:.0}%?       {}  →  {}",
        if gate2_fire {
            "✓".green()
        } else {
            "✗".dimmed()
        },
        format!("{:.1}% > {fail_thresh_pct:.0}%", f.failure_rate * 100.0).dimmed(),
        if gate2_fire {
            "DEBUGGING  ◀".red().bold()
        } else {
            "skip".dimmed()
        }
    );
    if gate2_fire {
        println!();
        println!("  {}", "Classification: DEBUGGING".bold().red());
        return;
    }

    let gap_ok = f.mean_gap_ms > 0.0 && f.mean_gap_ms < BURST_MAX_GAP_MS;
    let cnt_ok = f.cmd_count >= BURST_MIN_CMDS;
    let gate3_fire = gap_ok && cnt_ok;
    let burst_secs = (BURST_MAX_GAP_MS / 1000.0) as i64;
    println!(
        "  {} gap < {burst_secs}s AND cmds ≥ {BURST_MIN_CMDS}?   {}  AND  {}  →  {}",
        if gate3_fire {
            "✓".green()
        } else {
            "✗".dimmed()
        },
        if f.mean_gap_ms > 0.0 {
            format!(
                "{} < {burst_secs}s {}",
                fmt_gap(f.mean_gap_ms as i64),
                if gap_ok { "✓" } else { "✗" }
            )
            .dimmed()
        } else {
            "no gap data ✗".dimmed()
        },
        format!(
            "{} ≥ {BURST_MIN_CMDS} {}",
            f.cmd_count,
            if cnt_ok { "✓" } else { "✗" }
        )
        .dimmed(),
        if gate3_fire {
            "BURST  ◀".cyan().bold()
        } else {
            "skip".dimmed()
        }
    );
    if gate3_fire {
        println!();
        println!("  {}", "Classification: BURST".bold().cyan());
        return;
    }

    match f.tool_entropy {
        Some(ent) => {
            let exp_fire =
                ent >= FOCUSED_MAX_ENTROPY && f.unique_tools >= EXPLORATORY_MIN_UNIQUE_TOOLS;
            println!(
                "  {} entropy ≥ {FOCUSED_MAX_ENTROPY:.2} AND tools ≥ {EXPLORATORY_MIN_UNIQUE_TOOLS}?  {:.3} / {}  →  {}",
                if exp_fire { "✓".green() } else { "✗".dimmed() },
                ent,
                f.unique_tools,
                if exp_fire {
                    "EXPLORATORY  ◀".yellow().bold()
                } else {
                    "FOCUSED  ◀".green().bold()
                }
            );
        }
        None => {
            println!(
                "  {} pipeline steps present?   {}  →  {}",
                "✗".dimmed(),
                "none".dimmed(),
                "UNKNOWN  ◀".dimmed()
            );
        }
    }

    println!();
    let label = if c.archetype == Archetype::Unknown {
        "UNKNOWN (no gap data, no pipeline steps)"
            .dimmed()
            .to_string()
    } else {
        archetype_colored(&c.archetype, true)
    };
    println!("  Classification: {label}");
}

/// Compact one-line archetype summary for `session show` footer.
pub fn print_session_archetype_summary(f: &SessionFeatures, c: &Classification) {
    let archetype_str = archetype_colored(&c.archetype, false);
    let fail_pct = format!("{:.0}%", f.failure_rate * 100.0);
    let fail_str = if f.failure_rate > DEBUGGING_FAILURE_RATE {
        fail_pct.red().to_string()
    } else if f.failure_rate > 0.1 {
        fail_pct.yellow().to_string()
    } else {
        fail_pct.green().to_string()
    };
    let gap_str = if f.mean_gap_ms > 0.0 {
        fmt_gap(f.mean_gap_ms as i64).dimmed().to_string()
    } else {
        "-".dimmed().to_string()
    };
    let ent_str = match f.tool_entropy {
        Some(ent) => format!("{ent:.2}").dimmed().to_string(),
        None => "-".dimmed().to_string(),
    };
    let interrupted = if c.interrupted {
        "  ⚠ interrupted".truecolor(255, 165, 0).to_string()
    } else {
        String::new()
    };
    println!(
        "  archetype {}   fail {}   gap̄ {}   entropy {}{}",
        archetype_str, fail_str, gap_str, ent_str, interrupted
    );
}

/// Taint analysis: credential flow through pipelines.
pub fn print_taint(pipelines: &[TaintedPipeline], show_clean: bool) {
    println!(
        "{}",
        "=== taint analysis: credential flow ===".bold().cyan()
    );
    if pipelines.is_empty() {
        println!(
            "{}",
            "No commands with credential exposure found in corpus.".yellow()
        );
        println!(
            "{}",
            "  (Commands with --token, --password, API_KEY=… etc. will appear here once recorded)"
                .dimmed()
        );
        return;
    }

    let sink_count: usize = pipelines
        .iter()
        .flat_map(|p| &p.steps)
        .filter(|s| s.label.is_warning())
        .count();

    println!(
        "{} pipelines  {}",
        pipelines.len().to_string().yellow(),
        if sink_count > 0 {
            format!("{sink_count} ⚠  sinks reached").red().to_string()
        } else {
            "no sinks reached".dimmed().to_string()
        }
    );
    println!();

    for pipeline in pipelines {
        let ts = fmt_local_from_iso(&pipeline.timestamp_iso);
        println!(
            "{} {}",
            format!("[{ts}]").dimmed(),
            pipeline.command_text.bold()
        );

        for step in &pipeline.steps {
            if !show_clean && step.label == TaintLabel::Clean {
                continue;
            }

            let tool_padded = format!("{:<10}", truncate_chars(&step.tool, 10));
            let label_raw = match &step.label {
                TaintLabel::NetworkSink
                | TaintLabel::FileSink
                | TaintLabel::ProcessSink
                | TaintLabel::ResponseSink => format!("{} ⚠", step.label.as_str()),
                _ => step.label.as_str().to_string(),
            };
            let label_padded = format!("{label_raw:<16}");
            let label_cell = match &step.label {
                TaintLabel::Clean => label_padded.dimmed().to_string(),
                TaintLabel::TaintSource => label_padded.yellow().bold().to_string(),
                TaintLabel::CredentialUse => label_padded.yellow().to_string(),
                TaintLabel::Propagated => label_padded.dimmed().to_string(),
                TaintLabel::NetworkSink => label_padded.red().bold().to_string(),
                TaintLabel::FileSink => label_padded.red().to_string(),
                TaintLabel::ProcessSink => label_padded.red().to_string(),
                TaintLabel::Discarded => label_padded.green().dimmed().to_string(),
                TaintLabel::ResponseSink => label_padded.truecolor(255, 165, 0).to_string(),
            };

            let raw_display = truncate_chars(&step.raw, 60);

            println!(
                "  {:>2}  {}  [{}]  {}",
                step.step_index,
                tool_padded.cyan(),
                label_cell,
                raw_display.dimmed()
            );
        }
        println!();
    }
}

/// Terminal table: ranked directed edges with weight bar chart.
pub fn print_graph(edges: &[ToolEdge]) {
    if edges.is_empty() {
        println!(
            "{}",
            "No tool transitions recorded yet. Run some pipelines first.".yellow()
        );
        return;
    }
    println!("{}", "=== tool transition graph ===".bold().cyan());
    let mut tbl = new_table(&["#", "Weight", "From", "Via", "To", ""]);
    let max = edges.first().map(|e| e.weight).unwrap_or(1).max(1);
    for (i, e) in edges.iter().enumerate() {
        let bar_len = ((e.weight as f64 / max as f64) * 28.0) as usize;
        let connector_cell = match e.connector.as_str() {
            "|" => Cell::new("|").fg(Color::Green),
            "&&" => Cell::new("&&").fg(Color::Cyan),
            "||" => Cell::new("||").fg(Color::Yellow),
            ";" => Cell::new(";").fg(Color::DarkGrey),
            _ => Cell::new(&e.connector),
        };
        tbl.add_row(vec![
            Cell::new((i + 1).to_string()),
            Cell::new(e.weight.to_string()).fg(Color::Yellow),
            Cell::new(&e.from).fg(Color::Green),
            connector_cell,
            Cell::new(&e.to).fg(Color::Cyan),
            Cell::new("#".repeat(bar_len)).fg(Color::DarkGrey),
        ]);
    }
    println!("{tbl}");
    println!(
        "  {}  ({} pipe  {} cond  {} fallback  {} seq)",
        format!("{} edges shown", edges.len()).dimmed(),
        "|".green(),
        "&&".cyan(),
        "||".yellow(),
        ";".dimmed()
    );
}

/// Graphviz DOT output — pipe to `dot -Tpng -o graph.png` or `dot -Tsvg`.
pub fn print_dot(edges: &[ToolEdge]) {
    if edges.is_empty() {
        eprintln!("No tool transitions recorded yet.");
        return;
    }
    let max_weight = edges.iter().map(|e| e.weight).max().unwrap_or(1).max(1) as f64;

    println!("digraph tapeworm {{");
    println!("    rankdir=LR;");
    println!("    bgcolor=\"#1e1e1e\";");
    println!("    node [shape=box, style=filled, fillcolor=\"#2d2d2d\",");
    println!("          fontcolor=\"#e0e0e0\", fontname=\"monospace\", fontsize=11];");
    println!("    edge [fontname=\"monospace\", fontsize=9, fontcolor=\"#aaaaaa\"];");
    println!();

    let mut nodes: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for e in edges {
        nodes.insert(&e.from);
        nodes.insert(&e.to);
    }
    for node in &nodes {
        let escaped = node.replace('\\', "\\\\").replace('"', "\\\"");
        println!("    \"{escaped}\";");
    }
    println!();

    for e in edges {
        let penwidth = 0.5 + (e.weight as f64 / max_weight) * 5.5;
        let (color, style) = match e.connector.as_str() {
            "|" => ("#44bb66", "solid"),
            "&&" => ("#4499dd", "solid"),
            "||" => ("#dd8833", "dashed"),
            ";" => ("#888888", "dotted"),
            _ => ("#aaaaaa", "solid"),
        };
        let from = e.from.replace('\\', "\\\\").replace('"', "\\\"");
        let to = e.to.replace('\\', "\\\\").replace('"', "\\\"");
        println!(
            "    \"{from}\" -> \"{to}\" [label=\"{}\", penwidth={:.2}, color=\"{color}\", style=\"{style}\"];",
            e.weight, penwidth
        );
    }
    println!("}}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_chars_ascii_and_multibyte() {
        assert_eq!(truncate_chars("hello", 5), "hello");
        assert_eq!(truncate_chars("hello world", 5), "hell…");
        let s = "echo 🚀 — 日本語テスト — done";
        let t = truncate_chars(s, 10);
        assert_eq!(t.chars().count(), 10);
        assert!(t.ends_with('…'));
    }

    #[test]
    fn prefix_chars_multibyte_safe() {
        assert_eq!(prefix_chars("abcdef12345", 8), "abcdef12");
        assert_eq!(prefix_chars("αβγδεζηθικ", 4), "αβγδ");
        assert_eq!(prefix_chars("short", 8), "short");
    }

    #[test]
    fn shorten_cwd_respects_path_boundary() {
        assert_eq!(shorten_cwd("/home/alice", "/home/alice"), "~");
        assert_eq!(shorten_cwd("/home/alice/proj", "/home/alice"), "~/proj");
        assert_eq!(
            shorten_cwd("/home/alice2/sibling", "/home/alice"),
            "/home/alice2/sibling"
        );
        assert_eq!(shorten_cwd("/tmp/other", "/home/alice"), "/tmp/other");
        assert_eq!(shorten_cwd("/tmp/other", ""), "/tmp/other");
    }

    #[test]
    fn fmt_gap_and_duration() {
        assert_eq!(fmt_gap(450), "450ms");
        assert_eq!(fmt_gap(4_200), "4.2s");
        assert_eq!(fmt_gap(125_000), "2m5s");
        assert_eq!(fmt_gap(3_720_000), "1h2m");
        assert_eq!(fmt_duration(45), "45s");
        assert_eq!(fmt_duration(125), "2m5s");
        assert_eq!(fmt_duration(3_720), "1h2m");
    }

    #[test]
    fn fmt_local_from_iso_valid_and_fallback() {
        let formatted = fmt_local_from_iso("2026-03-26T18:00:00+00:00");
        assert_eq!(formatted.len(), 19);
        assert_eq!(fmt_local_from_iso("not-a-date"), "not-a-date");
    }
}
