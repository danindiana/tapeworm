//! Remediation, retention, compaction, shell init, and config validation handlers.

use super::ConfigCmd;
use crate::config::Config;
use crate::{config, db, display, shell, timefilter};
use anyhow::{bail, Context, Result};
use colored::Colorize;
use std::path::Path;

const FORGET_CONFIRM_ROWS: usize = 50;

/// Returns true when a `forget` match set is broad enough (>50 rows or >10% of the corpus)
/// to require explicit `--yes` consent before deleting.
pub(super) fn forget_needs_confirmation(matched: usize, total: usize) -> bool {
    matched > FORGET_CONFIRM_ROWS || (total > 0 && matched.saturating_mul(10) > total)
}

pub(super) fn handle_init(shell_name: &str, auto_embed: bool, cfg: &Config) {
    let do_embed = auto_embed || cfg.ollama.auto_embed;
    let snippet = match shell_name {
        "bash" => shell::bash_snippet(do_embed),
        _ => shell::zsh_snippet(do_embed),
    };
    print!("{snippet}");
}

pub(super) fn handle_forget(
    db_override: Option<&Path>,
    pattern: &str,
    dry_run: bool,
    yes: bool,
    backup: Option<&Path>,
) -> Result<()> {
    let mut conn = db::open(db_override)?;
    let preview = db::forget_matching(&mut conn, pattern, true)?;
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
        if let Some(bak) = backup {
            db::backup_into(&conn, bak)
                .with_context(|| format!("creating backup at {}", bak.display()))?;
            println!("{} Backup written to {}", "✓".green(), bak.display());
        }
        let deleted = db::forget_matching(&mut conn, pattern, false)?;
        println!(
            "{} Deleted {} command(s); database compacted and WAL truncated (see README on erasure limits).",
            "✓".green(),
            deleted.len()
        );
    }
    Ok(())
}

pub(super) fn handle_prune(
    db_override: Option<&Path>,
    before: &str,
    dry_run: bool,
    backup: Option<&Path>,
) -> Result<()> {
    let cutoff = timefilter::since_unix(before).context("parsing --before duration")?;
    let mut conn = db::open(db_override)?;
    if !dry_run {
        if let Some(bak) = backup {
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
    Ok(())
}

pub(super) fn handle_rescan_redaction(db_override: Option<&Path>, dry_run: bool) -> Result<()> {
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
    Ok(())
}

pub(super) fn handle_vacuum(db_override: Option<&Path>) -> Result<()> {
    let conn = db::open(db_override)?;
    db::vacuum(&conn)?;
    println!(
        "{} Compacted {} and truncated WAL (see README on erasure limits).",
        "✓".green(),
        db::db_path(db_override).display()
    );
    Ok(())
}

pub(super) fn handle_config(
    db_override: Option<&Path>,
    action: Option<ConfigCmd>,
) -> Result<()> {
    match action {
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
    }
    Ok(())
}
