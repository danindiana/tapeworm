mod archetype;
mod config;
mod db;
mod display;
mod embed;
mod parse;
mod record;
mod redact;
mod semantic;
mod shell;
mod taint;
mod timefilter;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use colored::Colorize;
use record::{CommandRecord, RecordInput};
use std::collections::HashMap;
use std::env;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "tapeworm",
    about = "Terminal Activity & Process Execution Workflow Observer/Recorder",
    version
)]
struct Cli {
    /// Override path to the SQLite database file (also via $TAPEWORM_DB)
    #[arg(long, global = true)]
    db_path: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print shell integration snippet — add `eval "$(tapeworm init)"` to .zshrc/.bashrc
    Init {
        /// Shell type: zsh (default) or bash
        #[arg(long, default_value = "zsh", value_parser = ["zsh", "bash"])]
        shell: String,
        /// Include --embed flag in hook (requires Ollama to be reachable at record time)
        #[arg(long)]
        auto_embed: bool,
    },

    /// Generate and print a new session UUID (used internally by shell snippets)
    SessionId,

    /// Record a command execution — called automatically by shell hooks
    Record {
        #[arg(long, allow_hyphen_values = true)]
        cmd: String,
        #[arg(long, allow_hyphen_values = true)]
        cwd: String,
        #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
        exit: i64,
        #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
        duration: i64,
        /// Milliseconds since the previous command finished (idle + think time)
        #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
        gap: i64,
        /// Command start timestamp in epoch milliseconds (captured synchronously in shell hook)
        #[arg(long)]
        started_at: Option<i64>,
        #[arg(long, default_value = "")]
        session: String,
        /// Also embed this command inline (silently skips if Ollama unavailable)
        #[arg(long)]
        embed: bool,
    },

    /// Display recent command history
    Log {
        /// Number of records to show
        #[arg(short, long)]
        limit: Option<usize>,
        /// Show commands since duration ago: 30s, 30m, 2h, 1d, 1w
        #[arg(long)]
        since: Option<String>,
        /// Show commands since midnight today
        #[arg(long)]
        today: bool,
        /// Filter to a specific session ID (or unique prefix)
        #[arg(long)]
        session: Option<String>,
        /// Show only commands that exited non-zero
        #[arg(long)]
        failures: bool,
    },

    /// Search command history by substring pattern
    Search {
        pattern: String,
        #[arg(short, long, default_value_t = 100)]
        limit: usize,
        /// Restrict to commands since duration ago: 30s, 30m, 2h, 1d, 1w
        #[arg(long)]
        since: Option<String>,
        /// Restrict to commands since midnight today
        #[arg(long)]
        today: bool,
    },

    /// Export records to stdout (optionally filtered by time or session)
    Export {
        #[arg(long, default_value = "json", value_parser = ["json", "csv"])]
        format: String,
        /// Restrict export to commands since duration ago: 30s, 30m, 2h, 1d, 1w
        #[arg(long)]
        since: Option<String>,
        /// Restrict export to commands since midnight today
        #[arg(long)]
        today: bool,
        /// Restrict export to a specific session ID (or unique prefix)
        #[arg(long)]
        session: Option<String>,
    },

    /// Show usage statistics and activity charts
    Stats {
        /// Restrict stats to commands since duration ago: 30s, 30m, 2h, 1d, 1w
        #[arg(long)]
        since: Option<String>,
        /// Restrict stats to commands since midnight today
        #[arg(long)]
        today: bool,
        /// Restrict stats to a specific session ID (or unique prefix)
        #[arg(long)]
        session: Option<String>,
    },

    /// Session intelligence: list sessions, show timeline, failure chains
    Session {
        #[command(subcommand)]
        action: SessionCmd,
    },

    /// Show top tools ranked by frequency across all pipeline steps
    Tools {
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
    },

    /// Show top pipeline patterns and most common pipe bigrams (A | B)
    Pipes {
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
    },

    /// Show tool transition graph — which tools flow into which, and how often
    Graph {
        /// Minimum edge weight to include (filters noise)
        #[arg(long, default_value_t = 2)]
        min_weight: i64,
        /// Output Graphviz DOT format — pipe to: dot -Tpng -o graph.png
        #[arg(long)]
        dot: bool,
        /// Edge type filter: all (default), pipe (| only), seq (&& / || / ;)
        #[arg(long, default_value = "all", value_parser = ["all", "pipe", "seq"])]
        edge_type: String,
        /// Max edges to show
        #[arg(short, long, default_value_t = 60)]
        limit: usize,
    },

    /// Generate Ollama embeddings for unprocessed commands (batched)
    Embed {
        /// Ollama embedding model
        #[arg(long)]
        model: Option<String>,
        /// Ollama base URL
        #[arg(long)]
        url: Option<String>,
        /// Max commands to embed in this run (0 = all pending)
        #[arg(short, long, default_value_t = 0)]
        limit: usize,
        /// Batch size per /api/embed request
        #[arg(long, default_value_t = embed::DEFAULT_BATCH_SIZE)]
        batch_size: usize,
    },

    /// Semantic similarity search using stored embeddings
    Semantic {
        /// Natural language query
        query: String,
        /// Number of results to return
        #[arg(short, long, default_value_t = 10)]
        limit: usize,
        /// Ollama base URL
        #[arg(long)]
        url: Option<String>,
        /// Embedding model (must match what was used during embed)
        #[arg(long)]
        model: Option<String>,
    },

    /// Forward taint analysis: trace credential flow through recorded pipelines
    Taint {
        /// Also show clean (untainted) steps in the output
        #[arg(long)]
        all: bool,
        /// Max tainted pipelines to display (0 = all)
        #[arg(short, long, default_value_t = 50)]
        limit: usize,
        /// Restrict to commands since duration ago: 30s, 30m, 2h, 1d, 1w
        #[arg(long)]
        since: Option<String>,
        /// Restrict to commands since midnight today
        #[arg(long)]
        today: bool,
    },

    /// Delete commands matching a substring (with cascade, compaction, and safety guard)
    Forget {
        /// Substring pattern to match against recorded commands
        pattern: String,
        /// Show matching rows without deleting anything
        #[arg(long)]
        dry_run: bool,
        /// Confirm broad deletions (>50 rows or >10% of history)
        #[arg(short = 'y', long)]
        yes: bool,
        /// Write a consistent SQLite backup (`VACUUM INTO`) to PATH before deleting
        #[arg(long)]
        backup: Option<PathBuf>,
    },

    /// Delete commands older than a retention window (with cascade and compaction)
    Prune {
        /// Delete commands older than this duration (e.g. 90d, 12w)
        #[arg(long)]
        before: String,
        /// Report how many rows would be deleted without deleting
        #[arg(long)]
        dry_run: bool,
        /// Write a consistent SQLite backup (`VACUUM INTO`) to PATH before pruning
        #[arg(long)]
        backup: Option<PathBuf>,
    },

    /// Re-apply current redaction rules to stored history rows (and drop stale embeddings)
    RescanRedaction {
        /// Preview which rows would be scrubbed without modifying the database
        #[arg(long)]
        dry_run: bool,
    },

    /// Compact the SQLite database file and truncate its WAL
    Vacuum,

    /// Show active configuration path and values, or validate the config file
    Config {
        #[command(subcommand)]
        action: Option<ConfigCmd>,
    },

    /// Print path to the SQLite database file
    DbPath,
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Validate the config file and report errors or warnings
    Validate,
}

#[derive(Subcommand)]
enum SessionCmd {
    /// List recent sessions with summary stats
    List {
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
    },
    /// Show full command timeline for a session
    Show {
        /// Session ID or unique prefix
        session_id: String,
        #[arg(short, long, default_value_t = 500)]
        limit: usize,
    },
    /// Show commands that ran immediately after a failure (failure chains)
    Failures {
        #[arg(short, long, default_value_t = 30)]
        limit: usize,
    },
    /// Classify sessions by behavioral archetype (burst / debugging / focused / exploratory)
    Archetype {
        #[arg(short, long, default_value_t = 30)]
        limit: usize,
        /// Explain classification for a specific session (ID or prefix)
        #[arg(long)]
        explain: Option<String>,
    },
}

fn resolve_since(since: Option<&str>, today: bool) -> Result<Option<i64>> {
    let since_ts = match since {
        Some(dur) => Some(timefilter::since_unix(dur).context("parsing --since duration")?),
        None => None,
    };
    let today_ts = if today {
        Some(timefilter::today_start_unix())
    } else {
        None
    };
    Ok(match (since_ts, today_ts) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    })
}

const FORGET_CONFIRM_ROWS: usize = 50;

/// Returns true when a `forget` match set is broad enough (>50 rows or >10% of the corpus)
/// to require explicit `--yes` consent before deleting.
fn forget_needs_confirmation(matched: usize, total: usize) -> bool {
    matched > FORGET_CONFIRM_ROWS || (total > 0 && matched * 10 > total)
}

fn load_single_session_classification(
    conn: &rusqlite::Connection,
    session_id: &str,
) -> Result<Option<(archetype::SessionFeatures, archetype::Classification)>> {
    let Some(raw) = db::session_raw_stats_exact(conn, session_id)? else {
        return Ok(None);
    };
    let sids = [raw.session_id.as_str()];
    let tool_map = db::session_tool_freqs(conn, &sids)?;
    let freqs = tool_map.get(&raw.session_id);
    let features = archetype::SessionFeatures::from_raw(raw, freqs);
    let classification = archetype::classify(&features);
    Ok(Some((features, classification)))
}

fn main() -> Result<()> {
    let cfg = config::load();
    let cli = Cli::parse();
    let db_override = cli.db_path.as_deref();

    match cli.command {
        Commands::Init { shell, auto_embed } => {
            let do_embed = auto_embed || cfg.ollama.auto_embed;
            let snippet = match shell.as_str() {
                "bash" => shell::bash_snippet(do_embed),
                _ => shell::zsh_snippet(do_embed),
            };
            print!("{snippet}");
        }

        Commands::SessionId => {
            println!("{}", uuid::Uuid::new_v4());
        }

        Commands::Record {
            cmd,
            cwd,
            exit,
            duration,
            gap,
            started_at,
            session,
            embed: do_embed,
        } => {
            if env::var("TAPEWORM_DISABLE").as_deref() == Ok("1")
                || cfg.privacy.should_exclude(&cmd, &cwd)
            {
                return Ok(());
            }

            let shell_name = env::var("TAPEWORM_SHELL").unwrap_or_else(|_| {
                env::var("SHELL")
                    .unwrap_or_default()
                    .rsplit('/')
                    .next()
                    .unwrap_or("unknown")
                    .to_string()
            });
            let user = env::var("USER").unwrap_or_default();
            let hostname = hostname::get()
                .map(|h| h.to_string_lossy().to_string())
                .unwrap_or_default();

            let redacted = redact::redact_command(&cmd);
            let r = CommandRecord::from_input(RecordInput {
                command: redacted,
                cwd,
                exit_code: exit,
                duration_ms: duration,
                gap_ms: gap,
                started_at_ms: started_at,
                shell: shell_name,
                user,
                hostname,
                session_id: session,
            });
            let steps = parse::parse_pipeline(&r.command);
            let mut conn = db::open(db_override)?;
            let command_id = db::insert_with_steps(&mut conn, &r, &steps)?;

            // Inline embedding — silently skip on any error so the hook never breaks
            if do_embed || cfg.ollama.auto_embed {
                let text = embed::embed_text(&r.command, &r.cwd);
                let client = embed::OllamaClient::new(&cfg.ollama.url, &cfg.ollama.model);
                if let Ok(vec) = client.embed(&text) {
                    let _ = db::insert_embedding(&conn, command_id, &cfg.ollama.model, &vec);
                }
            }
        }

        Commands::Log {
            limit,
            since,
            today,
            session,
            failures,
        } => {
            let conn = db::open(db_override)?;
            let lim = limit.unwrap_or(cfg.display.log_limit);
            let since_unix = resolve_since(since.as_deref(), today)?;

            let resolved_sid = match session.as_deref() {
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
        }

        Commands::Search {
            pattern,
            limit,
            since,
            today,
        } => {
            let conn = db::open(db_override)?;
            let since_unix = resolve_since(since.as_deref(), today)?;
            let records = db::query_commands(
                &conn,
                &db::CommandFilter {
                    session_id: None,
                    since_unix,
                    pattern: Some(&pattern),
                    failures_only: false,
                    ascending: false,
                    limit: Some(limit),
                },
            )?;
            display::print_log(&records);
        }

        Commands::Export {
            format,
            since,
            today,
            session,
        } => {
            let conn = db::open(db_override)?;
            let since_unix = resolve_since(since.as_deref(), today)?;
            let resolved_sid = match session.as_deref() {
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
            match format.as_str() {
                "csv" => export_csv(&conn, &filter)?,
                _ => export_json(&conn, &filter)?,
            }
        }

        Commands::Stats {
            since,
            today,
            session,
        } => {
            let conn = db::open(db_override)?;
            let since_unix = resolve_since(since.as_deref(), today)?;
            let resolved_sid = match session.as_deref() {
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
        }

        Commands::Session { action } => {
            let conn = db::open(db_override)?;
            match action {
                SessionCmd::List { limit } => {
                    let sessions = db::list_sessions(&conn, limit)?;
                    display::print_sessions(&sessions);
                }
                SessionCmd::Show { session_id, limit } => {
                    let Some(full_sid) = db::resolve_session_id(&conn, &session_id)? else {
                        display::print_session_timeline(&session_id, &[]);
                        return Ok(());
                    };
                    let records = db::query_commands(
                        &conn,
                        &db::CommandFilter {
                            session_id: Some(&full_sid),
                            ascending: true,
                            limit: Some(limit),
                            ..Default::default()
                        },
                    )?;
                    display::print_session_timeline(&full_sid, &records);
                    if let Some((features, classification)) =
                        load_single_session_classification(&conn, &full_sid)?
                    {
                        display::print_session_archetype_summary(&features, &classification);
                    }
                }
                SessionCmd::Failures { limit } => {
                    let chains = db::failure_chains(&conn, limit)?;
                    display::print_failure_chains(&chains);
                }
                SessionCmd::Archetype { limit, explain } => {
                    if let Some(sid_prefix) = explain {
                        let Some(full_sid) = db::resolve_session_id(&conn, &sid_prefix)? else {
                            bail!("No session found matching prefix '{sid_prefix}'.");
                        };
                        let Some((features, classification)) =
                            load_single_session_classification(&conn, &full_sid)?
                        else {
                            bail!("No session found matching prefix '{sid_prefix}'.");
                        };
                        display::print_archetype_explain(&features, &classification);
                    } else {
                        const BASELINE_CAP: usize = 500;
                        let fetch_limit = limit.max(BASELINE_CAP);
                        let all_raw = db::session_raw_stats(&conn, fetch_limit)?;
                        let all_sids: Vec<&str> =
                            all_raw.iter().map(|s| s.session_id.as_str()).collect();
                        let tool_map = db::session_tool_freqs(&conn, &all_sids)?;

                        let all_pairs: Vec<_> = all_raw
                            .into_iter()
                            .map(|s| {
                                let freqs = tool_map.get(&s.session_id);
                                let features = archetype::SessionFeatures::from_raw(s, freqs);
                                let classification = archetype::classify(&features);
                                (features, classification)
                            })
                            .collect();

                        let baseline_slice = &all_pairs[..BASELINE_CAP.min(all_pairs.len())];
                        let baseline = archetype::compute_baseline(baseline_slice);
                        let display_pairs = &all_pairs[..limit.min(all_pairs.len())];
                        display::print_archetypes(display_pairs, baseline.as_ref());
                    }
                }
            }
        }

        Commands::Tools { limit } => {
            let conn = db::open(db_override)?;
            let tools = db::top_tools(&conn, limit)?;
            display::print_tools(&tools);
        }

        Commands::Pipes { limit } => {
            let conn = db::open(db_override)?;
            let patterns = db::top_pipelines(&conn, limit)?;
            let bigrams = db::top_bigrams(&conn, limit)?;
            display::print_pipes(&patterns, &bigrams);
        }

        Commands::Graph {
            min_weight,
            dot,
            edge_type,
            limit,
        } => {
            let conn = db::open(db_override)?;
            let edges = db::tool_transitions(&conn, &edge_type, min_weight, limit)?;
            if dot {
                display::print_dot(&edges);
            } else {
                display::print_graph(&edges);
            }
        }

        Commands::Embed {
            model,
            url,
            limit,
            batch_size,
        } => {
            let model = model.unwrap_or(cfg.ollama.model.clone());
            let url = url.unwrap_or(cfg.ollama.url.clone());
            let batch_size = batch_size.max(1);
            let client = embed::OllamaClient::new(&url, &model);
            client.check_model().context("checking embedding model")?;

            let conn = db::open(db_override)?;
            let pending = db::get_unembedded(&conn, &model, limit)?;
            let total = pending.len();
            if total == 0 {
                println!("All commands already embedded for model '{model}'.");
            } else {
                println!("Embedding {total} commands with {model} (batch size {batch_size}) …");
                let mut done = 0usize;
                let mut errors = 0usize;
                for chunk in pending.chunks(batch_size) {
                    let texts: Vec<String> = chunk
                        .iter()
                        .map(|(_, cmd, cwd)| embed::embed_text(cmd, cwd))
                        .collect();
                    match client.embed_batch(&texts) {
                        Ok(vecs) => {
                            for ((command_id, _, _), vec) in chunk.iter().zip(vecs.iter()) {
                                match db::insert_embedding(&conn, *command_id, &model, vec) {
                                    Ok(()) => done += 1,
                                    Err(e) => {
                                        errors += 1;
                                        eprintln!(
                                            "\r  [{done}/{total}] DB error saving cmd {command_id}: {e}"
                                        );
                                    }
                                }
                            }
                            eprint!("\r  {done}/{total} embedded");
                        }
                        Err(e) => {
                            errors += chunk.len();
                            eprintln!("\r  [{done}/{total}] batch embed error: {e}");
                        }
                    }
                }
                eprintln!("\r  Done. {done} embedded, {errors} errors.              ");
            }
        }

        Commands::Semantic {
            query,
            limit,
            url,
            model,
        } => {
            let model = model.unwrap_or(cfg.ollama.model.clone());
            let url = url.unwrap_or(cfg.ollama.url.clone());
            let client = embed::OllamaClient::new(&url, &model);
            let query_vec = client
                .embed(&query)
                .context("embedding query — is Ollama running and model available?")?;

            let conn = db::open(db_override)?;
            let corpus = db::get_all_embeddings(&conn, &model)?;
            if corpus.is_empty() {
                bail!(
                    "No embeddings stored for model '{model}'. Run `tapeworm embed --model {model}` first."
                );
            }

            let matches = semantic::top_k_similar(&query_vec, &corpus, limit);
            let ids: Vec<i64> = matches.iter().map(|(id, _)| *id).collect();
            let rank: HashMap<i64, usize> =
                ids.iter().enumerate().map(|(idx, &id)| (id, idx)).collect();
            let mut records = db::get_commands_by_ids(&conn, &ids)?;
            records.sort_by_key(|r| {
                r.id.and_then(|id| rank.get(&id).copied())
                    .unwrap_or(usize::MAX)
            });
            display::print_semantic_results(&records, &matches);
        }

        Commands::Taint {
            all,
            limit,
            since,
            today,
        } => {
            let conn = db::open(db_override)?;
            let since_unix = resolve_since(since.as_deref(), today)?;
            let lim = if limit == 0 { None } else { Some(limit) };
            let rows = db::tainted_step_rows(&conn, since_unix, lim)?;
            let pipelines = taint::build_tainted_pipelines(rows);
            display::print_taint(&pipelines, all);
        }

        Commands::Forget {
            pattern,
            dry_run,
            yes,
            backup,
        } => {
            let mut conn = db::open(db_override)?;
            let preview = db::forget_matching(&mut conn, &pattern, true)?;
            if preview.is_empty() {
                println!("{}", "No matching commands found.".yellow());
            } else if dry_run {
                println!(
                    "{} {} command(s) would be deleted (dry-run):",
                    "⚠".yellow(),
                    preview.len()
                );
                display::print_log(&preview[..preview.len().min(50)]);
                if preview.len() > 50 {
                    println!("  … and {} more", preview.len() - 50);
                }
            } else {
                let total = db::total_count(&conn)?;
                if !yes && forget_needs_confirmation(preview.len(), total) {
                    let pct = if total > 0 {
                        (preview.len() as f64 / total as f64) * 100.0
                    } else {
                        100.0
                    };
                    bail!(
                        "Refusing to delete {} of {} commands ({pct:.1}%) without --yes. \
                         Inspect with `tapeworm forget {:?} --dry-run` first, or re-run with --yes \
                         (and optionally --backup <path>).",
                        preview.len(),
                        total,
                        pattern
                    );
                }
                if let Some(ref bak) = backup {
                    db::backup_into(&conn, bak)
                        .with_context(|| format!("creating backup at {}", bak.display()))?;
                    println!("{} Backup written to {}", "✓".green(), bak.display());
                }
                let deleted = db::forget_matching(&mut conn, &pattern, false)?;
                println!(
                    "{} Deleted {} command(s); database compacted and WAL truncated (see README on erasure limits).",
                    "✓".green(),
                    deleted.len()
                );
            }
        }

        Commands::Prune {
            before,
            dry_run,
            backup,
        } => {
            let cutoff = timefilter::since_unix(&before).context("parsing --before duration")?;
            let mut conn = db::open(db_override)?;
            if !dry_run {
                if let Some(ref bak) = backup {
                    let count = db::prune_before(&mut conn, cutoff, true)?;
                    if count > 0 {
                        db::backup_into(&conn, bak)
                            .with_context(|| format!("creating backup at {}", bak.display()))?;
                        println!("{} Backup written to {}", "✓".green(), bak.display());
                    }
                }
            }
            let count = db::prune_before(&mut conn, cutoff, dry_run)?;
            if dry_run {
                println!(
                    "{} {count} command(s) older than {before} would be deleted (dry-run).",
                    "⚠".yellow()
                );
            } else {
                println!(
                    "{} Pruned {count} command(s) older than {before}; database compacted and WAL truncated (see README on erasure limits).",
                    "✓".green()
                );
            }
        }

        Commands::RescanRedaction { dry_run } => {
            let mut conn = db::open(db_override)?;
            let changes = db::rescan_redaction(&mut conn, dry_run)?;
            if changes.is_empty() {
                println!(
                    "{} No stored commands needed additional redaction.",
                    "✓".green()
                );
            } else if dry_run {
                println!(
                    "{} {} command(s) would be scrubbed (dry-run):",
                    "⚠".yellow(),
                    changes.len()
                );
                for (id, _old, new_cmd) in changes.iter().take(30) {
                    println!("  #{id}: {new_cmd}");
                }
                if changes.len() > 30 {
                    println!("  … and {} more", changes.len() - 30);
                }
            } else {
                println!(
                    "{} Scrubbed {} command(s), refreshed pipeline_steps, dropped stale embeddings; database compacted and WAL truncated (see README on erasure limits).",
                    "✓".green(),
                    changes.len()
                );
            }
        }

        Commands::Vacuum => {
            let conn = db::open(db_override)?;
            db::vacuum(&conn)?;
            println!(
                "{} Compacted {} and truncated WAL (see README on erasure limits).",
                "✓".green(),
                db::db_path(db_override).display()
            );
        }

        Commands::Config { action } => match action {
            None => {
                let path = config::config_path();
                println!("Config file: {}", path.display());
                if path.exists() {
                    println!("{}", std::fs::read_to_string(&path)?);
                } else {
                    let created = config::init_default()?;
                    println!("Created default config at {}", created.display());
                    println!("{}", std::fs::read_to_string(&created)?);
                }
            }
            Some(ConfigCmd::Validate) => {
                let path = config::config_path();
                println!("Config file: {}", path.display());

                let parsed_cfg = if path.exists() {
                    let text = std::fs::read_to_string(&path)?;
                    match toml::from_str::<config::Config>(&text) {
                        Ok(c) => c,
                        Err(e) => {
                            println!("  {} TOML parse error: {e}", "✗".red());
                            bail!("config validation failed");
                        }
                    }
                } else {
                    println!("  (no config file — using built-in defaults)");
                    config::Config::default()
                };

                let issues = config::validate(&parsed_cfg);
                let mut error_count = 0usize;
                if issues.is_empty() {
                    println!("  {} config is valid", "✓".green());
                } else {
                    for issue in &issues {
                        match issue.severity {
                            config::Severity::Error => {
                                error_count += 1;
                                println!("  {} {}", "✗".red(), issue.message);
                            }
                            config::Severity::Warning => {
                                println!("  {} {}", "⚠".yellow(), issue.message);
                            }
                        }
                    }
                }

                // Read-only migration ledger inspection (never creates DB or runs migrations)
                println!();
                println!("DB: {}", db::db_path(db_override).display());
                match db::open_readonly(db_override) {
                    Ok(None) => println!("  (database does not exist yet)"),
                    Ok(Some(conn)) => match db::schema_versions(&conn) {
                        Ok(versions) if versions.is_empty() => {
                            println!("  migrations: ledger empty (pre-ledger DB)");
                        }
                        Ok(versions) => {
                            for (v, ts) in &versions {
                                println!("  {} v{v} applied {ts}", "✓".green());
                            }
                        }
                        Err(e) => {
                            println!("  {} could not read migration ledger: {e}", "⚠".yellow())
                        }
                    },
                    Err(e) => println!("  {} could not open DB read-only: {e}", "⚠".yellow()),
                }

                if error_count > 0 {
                    bail!("config validation failed with {error_count} error(s)");
                }
            }
        },

        Commands::DbPath => {
            println!("{}", db::db_path(db_override).display());
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_accepts_hyphen_leading_cmd_in_record() {
        let cli = Cli::try_parse_from([
            "tapeworm", "record", "--cmd", "--help", "--cwd", "/tmp", "--exit", "-1",
        ])
        .unwrap();
        match cli.command {
            Commands::Record { cmd, exit, .. } => {
                assert_eq!(cmd, "--help");
                assert_eq!(exit, -1);
            }
            _ => panic!("expected Record"),
        }
    }

    #[test]
    fn cli_rejects_invalid_shell_and_edge_type() {
        assert!(Cli::try_parse_from(["tapeworm", "init", "--shell", "fish"]).is_err());
        assert!(Cli::try_parse_from(["tapeworm", "graph", "--edge-type", "bogus"]).is_err());
    }

    #[test]
    fn cli_accepts_global_db_path_and_remediation_commands() {
        let cli = Cli::try_parse_from([
            "tapeworm",
            "--db-path",
            "/tmp/test.db",
            "forget",
            "secret",
            "--dry-run",
            "--yes",
            "--backup",
            "/tmp/bak.db",
        ])
        .unwrap();
        assert_eq!(cli.db_path.unwrap(), PathBuf::from("/tmp/test.db"));
        assert!(matches!(
            cli.command,
            Commands::Forget {
                dry_run: true,
                yes: true,
                backup: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn forget_confirmation_threshold_guards_broad_deletes() {
        assert!(!forget_needs_confirmation(1, 100));
        assert!(!forget_needs_confirmation(10, 100)); // exactly 10%
        assert!(forget_needs_confirmation(11, 100)); // > 10%
        assert!(forget_needs_confirmation(6, 6)); // wipes whole small DB
        assert!(!forget_needs_confirmation(50, 10_000));
        assert!(forget_needs_confirmation(51, 10_000)); // > 50 rows
    }
}
