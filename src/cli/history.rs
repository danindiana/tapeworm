//! Command recording, querying, streaming export, stats, pipelines, graph, and taint handlers.

use super::resolve_since;
use crate::config::Config;
use crate::record::{CommandRecord, RecordInput};
use crate::{db, display, embed, parse, redact, taint};
use anyhow::Result;
use std::env;
use std::io::{self, BufWriter, Write};
use std::path::Path;

pub(super) struct RecordArgs {
    pub(super) cmd: String,
    pub(super) cwd: String,
    pub(super) exit: i64,
    pub(super) duration: i64,
    pub(super) gap: i64,
    pub(super) started_at: Option<i64>,
    pub(super) session: String,
    pub(super) do_embed: bool,
}

pub(super) fn handle_record(
    db_override: Option<&Path>,
    cfg: &Config,
    args: RecordArgs,
) -> Result<()> {
    if env::var("TAPEWORM_DISABLE").as_deref() == Ok("1")
        || cfg.privacy.should_exclude(&args.cmd, &args.cwd)
    {
        return Ok(());
    }

    let shell_name = env::var("TAPEWORM_SHELL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            env::var("SHELL")
                .unwrap_or_default()
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_string()
        });
    let user = env::var("USER").unwrap_or_default();
    let hostname = hostname::get()
        .map(|h| h.to_string_lossy().to_string())
        .unwrap_or_default();

    let redacted = redact::redact_command(&args.cmd);
    let r = CommandRecord::from_input(RecordInput {
        command: redacted,
        cwd: args.cwd,
        exit_code: args.exit,
        duration_ms: args.duration,
        gap_ms: args.gap,
        started_at_ms: args.started_at,
        shell: shell_name,
        user,
        hostname,
        session_id: args.session,
    });
    let steps = parse::parse_pipeline(&r.command);
    let mut conn = db::open(db_override)?;
    let command_id = db::insert_with_steps(&mut conn, &r, &steps)?;

    // Inline embedding — silently skip on any error so the hook never breaks
    if args.do_embed || cfg.ollama.auto_embed {
        let text = embed::embed_text(&r.command, &r.cwd);
        let client = embed::OllamaClient::new(&cfg.ollama.url, &cfg.ollama.model);
        if let Ok(vec) = client.embed(&text) {
            let _ = db::insert_embedding(&conn, command_id, &cfg.ollama.model, &vec);
        }
    }
    Ok(())
}

pub(super) fn handle_log(
    db_override: Option<&Path>,
    cfg: &Config,
    limit: Option<usize>,
    since: Option<&str>,
    today: bool,
    session: Option<&str>,
    failures: bool,
) -> Result<()> {
    let conn = db::open(db_override)?;
    let lim = limit.unwrap_or(cfg.display.log_limit);
    let since_unix = resolve_since(since, today)?;

    let resolved_sid = match session {
        Some(prefix) => match db::resolve_session_id(&conn, prefix)? {
            Some(full) => Some(full),
            None => {
                display::print_log(&[]);
                return Ok(());
            }
        },
        None => None,
    };

    let records = db::query_commands(
        &conn,
        &db::CommandFilter {
            session_id: resolved_sid.as_deref(),
            since_unix,
            pattern: None,
            failures_only: failures,
            ascending: false,
            limit: Some(lim),
        },
    )?;
    display::print_log(&records);
    Ok(())
}

pub(super) fn handle_search(
    db_override: Option<&Path>,
    pattern: &str,
    limit: usize,
    since: Option<&str>,
    today: bool,
) -> Result<()> {
    let conn = db::open(db_override)?;
    let since_unix = resolve_since(since, today)?;
    let records = db::query_commands(
        &conn,
        &db::CommandFilter {
            session_id: None,
            since_unix,
            pattern: Some(pattern),
            failures_only: false,
            ascending: false,
            limit: Some(limit),
        },
    )?;
    display::print_log(&records);
    Ok(())
}

pub(super) fn handle_export(
    db_override: Option<&Path>,
    format: &str,
    since: Option<&str>,
    today: bool,
    session: Option<&str>,
) -> Result<()> {
    let conn = db::open(db_override)?;
    let since_unix = resolve_since(since, today)?;
    let resolved_sid = match session {
        Some(prefix) => match db::resolve_session_id(&conn, prefix)? {
            Some(full) => Some(full),
            None => {
                if format == "json" {
                    println!("[]");
                }
                return Ok(());
            }
        },
        None => None,
    };
    let filter = db::CommandFilter {
        session_id: resolved_sid.as_deref(),
        since_unix,
        ascending: true,
        ..Default::default()
    };
    match format {
        "csv" => export_csv(&conn, &filter)?,
        _ => export_json(&conn, &filter)?,
    }
    Ok(())
}

pub(super) fn handle_stats(
    db_override: Option<&Path>,
    since: Option<&str>,
    today: bool,
    session: Option<&str>,
) -> Result<()> {
    let conn = db::open(db_override)?;
    let since_unix = resolve_since(since, today)?;
    let resolved_sid = match session {
        Some(prefix) => match db::resolve_session_id(&conn, prefix)? {
            Some(full) => Some(full),
            None => {
                display::print_stats(0, 0.0, &[], &[]);
                return Ok(());
            }
        },
        None => None,
    };
    let filter = db::CommandFilter {
        session_id: resolved_sid.as_deref(),
        since_unix,
        ..Default::default()
    };
    let summary = db::stats_summary(&conn, &filter, 20)?;
    display::print_stats(
        summary.total,
        summary.avg_ms,
        &summary.top_commands,
        &summary.hourly,
    );
    Ok(())
}

pub(super) fn handle_tools(db_override: Option<&Path>, limit: usize) -> Result<()> {
    let conn = db::open(db_override)?;
    let tools = db::top_tools(&conn, limit)?;
    display::print_tools(&tools);
    Ok(())
}

pub(super) fn handle_pipes(db_override: Option<&Path>, limit: usize) -> Result<()> {
    let conn = db::open(db_override)?;
    let patterns = db::top_pipelines(&conn, limit)?;
    let bigrams = db::top_bigrams(&conn, limit)?;
    display::print_pipes(&patterns, &bigrams);
    Ok(())
}

pub(super) fn handle_graph(
    db_override: Option<&Path>,
    min_weight: i64,
    dot: bool,
    edge_type: &str,
    limit: usize,
) -> Result<()> {
    let conn = db::open(db_override)?;
    let edges = db::tool_transitions(&conn, edge_type, min_weight, limit)?;
    if dot {
        display::print_dot(&edges);
    } else {
        display::print_graph(&edges);
    }
    Ok(())
}

pub(super) fn handle_taint(
    db_override: Option<&Path>,
    all: bool,
    limit: usize,
    since: Option<&str>,
    today: bool,
) -> Result<()> {
    let conn = db::open(db_override)?;
    let since_unix = resolve_since(since, today)?;
    let lim = if limit == 0 { None } else { Some(limit) };
    let rows = db::tainted_step_rows(&conn, since_unix, lim)?;
    let pipelines = taint::build_tainted_pipelines(rows);
    display::print_taint(&pipelines, all);
    Ok(())
}

/// Stream matching records as a pretty-printed JSON array without buffering everything in RAM.
fn export_json(conn: &rusqlite::Connection, filter: &db::CommandFilter<'_>) -> Result<()> {
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    writeln!(out, "[")?;
    let mut first = true;
    db::for_each_command(conn, filter, |r| {
        if !first {
            writeln!(out, ",")?;
        }
        first = false;
        let json = serde_json::to_string_pretty(&r)?;
        for (i, line) in json.lines().enumerate() {
            if i > 0 {
                writeln!(out)?;
            }
            write!(out, "  {line}")?;
        }
        Ok(())
    })?;
    if !first {
        writeln!(out)?;
    }
    writeln!(out, "]")?;
    out.flush()?;
    Ok(())
}

/// Stream matching records as CSV without buffering everything in RAM.
fn export_csv(conn: &rusqlite::Connection, filter: &db::CommandFilter<'_>) -> Result<()> {
    let stdout = io::stdout();
    let mut wtr = csv::Writer::from_writer(BufWriter::new(stdout.lock()));
    wtr.write_record([
        "id",
        "timestamp_unix",
        "timestamp_ms",
        "timestamp_iso",
        "command",
        "cwd",
        "exit_code",
        "duration_ms",
        "gap_ms",
        "shell",
        "user",
        "hostname",
        "session_id",
    ])?;
    db::for_each_command(conn, filter, |r| {
        wtr.write_record([
            r.id.map(|i| i.to_string()).unwrap_or_default(),
            r.timestamp_unix.to_string(),
            r.timestamp_ms.to_string(),
            r.timestamp_iso,
            r.command,
            r.cwd,
            r.exit_code.to_string(),
            r.duration_ms.to_string(),
            r.gap_ms.to_string(),
            r.shell,
            r.user,
            r.hostname,
            r.session_id,
        ])?;
        Ok(())
    })?;
    wtr.flush()?;
    Ok(())
}
