//! Stats charts, taint analysis reports, tool transition graphs, and Graphviz DOT export.

use super::{fmt_local_from_iso, new_table, truncate_chars};
use crate::db::ToolEdge;
use crate::taint::{TaintLabel, TaintedPipeline};
use colored::Colorize;
use comfy_table::{Cell, Color};

pub(crate) fn print_stats(
    total: i64,
    avg_ms: f64,
    top_cmds: &[(String, i64)],
    hourly: &[(i64, i64)],
) {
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

/// Taint analysis: credential flow through pipelines.
pub(crate) fn print_taint(pipelines: &[TaintedPipeline], show_clean: bool) {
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
pub(crate) fn print_graph(edges: &[ToolEdge]) {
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

pub(super) fn escape_dot_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// Graphviz DOT output — pipe to `dot -Tpng -o graph.png` or `dot -Tsvg`.
pub(crate) fn print_dot(edges: &[ToolEdge]) {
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
        let escaped = escape_dot_label(node);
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
        let from = escape_dot_label(&e.from);
        let to = escape_dot_label(&e.to);
        println!(
            "    \"{from}\" -> \"{to}\" [label=\"{}\", penwidth={:.2}, color=\"{color}\", style=\"{style}\"];",
            e.weight, penwidth
        );
    }
    println!("}}");
}
