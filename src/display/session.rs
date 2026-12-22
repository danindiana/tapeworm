//! Session timelines, gap histograms, and behavioral archetype reports.

use super::{
    archetype_colored, exit_cell, fmt_duration, fmt_gap, fmt_local, home_dir_str, new_table,
    prefix_chars, shorten_cwd, truncate_chars,
};
use crate::archetype::{
    Archetype, BaselineStats, Classification, SessionFeatures, BURST_MAX_GAP_MS, BURST_MIN_CMDS,
    DEBUGGING_FAILURE_RATE, EXPLORATORY_MIN_UNIQUE_TOOLS, FOCUSED_MAX_ENTROPY, MIN_CMDS,
};
use crate::db::SessionSummary;
use crate::record::CommandRecord;
use colored::Colorize;
use comfy_table::{Cell, Color};

pub(crate) fn print_sessions(sessions: &[SessionSummary]) {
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

pub(crate) fn print_session_timeline(session_id: &str, records: &[CommandRecord]) {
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

/// Session archetype classification table.
pub(crate) fn print_archetypes(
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
pub(crate) fn print_archetype_explain(f: &SessionFeatures, c: &Classification) {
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
    let burst_secs = BURST_MAX_GAP_MS / 1000.0;
    println!(
        "  {} gap < {burst_secs:.1}s AND cmds ≥ {BURST_MIN_CMDS}? {}  AND  {}  →  {}",
        if gate3_fire {
            "✓".green()
        } else {
            "✗".dimmed()
        },
        if f.mean_gap_ms > 0.0 {
            format!(
                "{} < {burst_secs:.1}s {}",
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
pub(crate) fn print_session_archetype_summary(f: &SessionFeatures, c: &Classification) {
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
