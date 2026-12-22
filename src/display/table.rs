//! Tabular terminal views: command log, semantic results, tools, pipes, and failure chains.

use super::{exit_cell, fmt_local, home_dir_str, new_table, shorten_cwd, truncate_chars};
use crate::record::CommandRecord;
use colored::Colorize;
use comfy_table::{Cell, Color};

pub(crate) fn print_log(records: &[CommandRecord]) {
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

pub(crate) fn print_failure_chains(pairs: &[(CommandRecord, CommandRecord)]) {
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

pub(crate) fn print_semantic_results(records: &[CommandRecord], scores: &[(i64, f32)]) {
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

pub(crate) fn print_tools(top_tools: &[(String, i64)]) {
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

pub(crate) fn print_pipes(patterns: &[(String, i64)], bigrams: &[(String, String, i64)]) {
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
