//! SQLite write operations: inserts, embeddings, backups, remediation, and compaction.

use super::query::{query_commands, CommandFilter};
use super::{escape_like, tighten_permissions};
use crate::parse::PipelineStep;
use crate::record::CommandRecord;
use anyhow::{anyhow, bail, Result};
use rusqlite::{params, Connection, TransactionBehavior};
use std::path::Path;

/// Insert a command record and its parsed pipeline steps atomically in one transaction.
pub(crate) fn insert_with_steps(
    conn: &mut Connection,
    r: &CommandRecord,
    steps: &[PipelineStep],
) -> Result<i64> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let command_id = insert(&tx, r)?;
    if !steps.is_empty() {
        insert_pipeline_steps(&tx, command_id, steps)?;
    }
    tx.commit()?;
    Ok(command_id)
}

pub(super) fn insert(conn: &Connection, r: &CommandRecord) -> Result<i64> {
    conn.execute(
        "INSERT INTO commands
         (timestamp_unix, timestamp_ms, timestamp_iso, command, cwd, exit_code,
          duration_ms, gap_ms, shell, user, hostname, session_id)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![
            r.timestamp_unix,
            r.timestamp_ms,
            r.timestamp_iso,
            r.command,
            r.cwd,
            r.exit_code,
            r.duration_ms,
            r.gap_ms,
            r.shell,
            r.user,
            r.hostname,
            r.session_id,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub(super) fn insert_pipeline_steps(
    conn: &Connection,
    command_id: i64,
    steps: &[PipelineStep],
) -> Result<()> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO pipeline_steps (command_id, step_index, tool, raw, connector)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for step in steps {
        stmt.execute(params![
            command_id,
            step.index as i64,
            step.tool,
            step.raw,
            step.connector,
        ])?;
    }
    Ok(())
}

pub(crate) fn insert_embedding(
    conn: &Connection,
    command_id: i64,
    model: &str,
    embedding: &[f32],
) -> Result<()> {
    let blob = crate::embed::vec_to_blob(embedding);
    conn.execute(
        "INSERT OR REPLACE INTO command_embeddings (command_id, model, embedding)
         VALUES (?1, ?2, ?3)",
        params![command_id, model, blob],
    )?;
    Ok(())
}

/// Write a consistent standalone backup of the database via `VACUUM INTO`, with `0600` perms.
pub(crate) fn backup_into(conn: &Connection, dest: &Path) -> Result<()> {
    if dest.exists() {
        bail!("backup path already exists: {}", dest.display());
    }
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let dest_str = dest
        .to_str()
        .ok_or_else(|| anyhow!("backup path is not valid UTF-8: {}", dest.display()))?;
    conn.execute("VACUUM INTO ?1", params![dest_str])?;
    tighten_permissions(dest);
    Ok(())
}

fn compact_and_truncate_wal(conn: &Connection) -> Result<()> {
    conn.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")?;
    Ok(())
}

/// Find (and optionally delete + compact) commands matching substring `pattern`.
pub(crate) fn forget_matching(
    conn: &mut Connection,
    pattern: &str,
    dry_run: bool,
) -> Result<Vec<CommandRecord>> {
    if pattern.is_empty() {
        bail!("pattern must not be empty");
    }
    let matched = query_commands(
        conn,
        &CommandFilter {
            pattern: Some(pattern),
            ascending: false,
            ..Default::default()
        },
    )?;
    if dry_run || matched.is_empty() {
        return Ok(matched);
    }

    conn.execute_batch("PRAGMA secure_delete=ON;")?;
    let like = format!("%{}%", escape_like(pattern));
    {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM commands WHERE command LIKE ?1 ESCAPE '\\'",
            params![like],
        )?;
        tx.commit()?;
    }
    compact_and_truncate_wal(conn)?;
    Ok(matched)
}

/// Count (and optionally delete + compact) commands older than `cutoff_unix`.
pub(crate) fn prune_before(conn: &mut Connection, cutoff_unix: i64, dry_run: bool) -> Result<usize> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM commands WHERE timestamp_unix < ?1",
        params![cutoff_unix],
        |r| r.get(0),
    )?;
    let count = count.max(0) as usize;
    if dry_run || count == 0 {
        return Ok(count);
    }

    conn.execute_batch("PRAGMA secure_delete=ON;")?;
    {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM commands WHERE timestamp_unix < ?1",
            params![cutoff_unix],
        )?;
        tx.commit()?;
    }
    compact_and_truncate_wal(conn)?;
    Ok(count)
}

/// Re-run the current redaction rules over all stored commands.
/// Returns `(command_id, old_command, new_command)` for every row that changed.
/// When `!dry_run`, updates `commands.command`, refreshes `pipeline_steps`, deletes stale
/// `command_embeddings` (which may have been generated from plaintext), and runs `VACUUM`.
pub(crate) fn rescan_redaction(
    conn: &mut Connection,
    dry_run: bool,
) -> Result<Vec<(i64, String, String)>> {
    let all_rows: Vec<(i64, String)> = {
        let mut stmt = conn.prepare("SELECT id, command FROM commands ORDER BY id ASC")?;
        let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        mapped.collect::<rusqlite::Result<_>>()?
    };

    let mut changes: Vec<(i64, String, String)> = Vec::new();
    for (id, cmd) in all_rows {
        let redacted = crate::redact::redact_command(&cmd);
        if redacted != cmd {
            changes.push((id, cmd, redacted));
        }
    }

    if dry_run || changes.is_empty() {
        return Ok(changes);
    }

    conn.execute_batch("PRAGMA secure_delete=ON;")?;
    {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (id, _, new_cmd) in &changes {
            tx.execute(
                "UPDATE commands SET command = ?1 WHERE id = ?2",
                params![new_cmd, id],
            )?;
            tx.execute(
                "DELETE FROM pipeline_steps WHERE command_id = ?1",
                params![id],
            )?;
            let steps = crate::parse::parse_pipeline(new_cmd);
            if !steps.is_empty() {
                insert_pipeline_steps(&tx, *id, &steps)?;
            }
            tx.execute(
                "DELETE FROM command_embeddings WHERE command_id = ?1",
                params![id],
            )?;
        }
        tx.commit()?;
    }
    compact_and_truncate_wal(conn)?;
    Ok(changes)
}

/// Compact the SQLite database file and checkpoint/truncate its WAL.
pub(crate) fn vacuum(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA secure_delete=ON;")?;
    compact_and_truncate_wal(conn)?;
    Ok(())
}
