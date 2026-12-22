//! CLI argument definitions and top-level subcommand dispatch.

mod embed;
mod history;
mod maintenance;
mod session;

#[cfg(test)]
mod tests;

use crate::config::Config;
use crate::timefilter;
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "tapeworm",
    about = "Terminal Activity & Process Execution Workflow Observer/Recorder",
    version
)]
pub(crate) struct Cli {
    /// Override path to the SQLite database file (also via $TAPEWORM_DB)
    #[arg(long, global = true)]
    pub(crate) db_path: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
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
        #[arg(long, default_value_t = crate::embed::DEFAULT_BATCH_SIZE)]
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
pub(crate) enum ConfigCmd {
    /// Validate the config file and report errors or warnings
    Validate,
}

#[derive(Subcommand)]
pub(crate) enum SessionCmd {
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

pub(super) fn resolve_since(since: Option<&str>, today: bool) -> Result<Option<i64>> {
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

pub(crate) fn dispatch(cli: Cli, cfg: &Config) -> Result<()> {
    let db_override = cli.db_path.as_deref();

    match cli.command {
        Commands::Init { shell, auto_embed } => {
            maintenance::handle_init(&shell, auto_embed, cfg);
            Ok(())
        }
        Commands::SessionId => {
            println!("{}", uuid::Uuid::new_v4());
            Ok(())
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
        } => history::handle_record(
            db_override,
            cfg,
            history::RecordArgs {
                cmd,
                cwd,
                exit,
                duration,
                gap,
                started_at,
                session,
                do_embed,
            },
        ),
        Commands::Log {
            limit,
            since,
            today,
            session,
            failures,
        } => history::handle_log(
            db_override,
            cfg,
            limit,
            since.as_deref(),
            today,
            session.as_deref(),
            failures,
        ),
        Commands::Search {
            pattern,
            limit,
            since,
            today,
        } => history::handle_search(db_override, &pattern, limit, since.as_deref(), today),
        Commands::Export {
            format,
            since,
            today,
            session,
        } => history::handle_export(
            db_override,
            &format,
            since.as_deref(),
            today,
            session.as_deref(),
        ),
        Commands::Stats {
            since,
            today,
            session,
        } => history::handle_stats(db_override, since.as_deref(), today, session.as_deref()),
        Commands::Session { action } => session::handle_session(db_override, action),
        Commands::Tools { limit } => history::handle_tools(db_override, limit),
        Commands::Pipes { limit } => history::handle_pipes(db_override, limit),
        Commands::Graph {
            min_weight,
            dot,
            edge_type,
            limit,
        } => history::handle_graph(db_override, min_weight, dot, &edge_type, limit),
        Commands::Embed {
            model,
            url,
            limit,
            batch_size,
        } => embed::handle_embed(db_override, cfg, model, url, limit, batch_size),
        Commands::Semantic {
            query,
            limit,
            url,
            model,
        } => embed::handle_semantic(db_override, cfg, &query, limit, url, model),
        Commands::Taint {
            all,
            limit,
            since,
            today,
        } => history::handle_taint(db_override, all, limit, since.as_deref(), today),
        Commands::Forget {
            pattern,
            dry_run,
            yes,
            backup,
        } => maintenance::handle_forget(db_override, &pattern, dry_run, yes, backup.as_deref()),
        Commands::Prune {
            before,
            dry_run,
            backup,
        } => maintenance::handle_prune(db_override, &before, dry_run, backup.as_deref()),
        Commands::RescanRedaction { dry_run } => {
            maintenance::handle_rescan_redaction(db_override, dry_run)
        }
        Commands::Vacuum => maintenance::handle_vacuum(db_override),
        Commands::Config { action } => maintenance::handle_config(db_override, action),
        Commands::DbPath => {
            println!("{}", crate::db::db_path(db_override).display());
            Ok(())
        }
    }
}
