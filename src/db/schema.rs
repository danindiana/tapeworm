//! Versioned SQLite schema migrations and migration ledger inspection.

use super::write::insert_pipeline_steps;
use anyhow::Result;
use rusqlite::{params, Connection, TransactionBehavior};

pub(super) const CURRENT_SCHEMA_VERSION: i64 = 5;

pub(super) fn migrate(conn: &mut Connection) -> Result<()> {
    conn.execute_batch("PRAGMA foreign_keys=ON;")?;

    // Fast path: read schema_versions without acquiring any write lock.
    // Once at CURRENT_SCHEMA_VERSION, `tapeworm record` incurs zero migration write locks.
    let current_ver: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_versions",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if current_ver >= CURRENT_SCHEMA_VERSION {
        return Ok(());
    }

    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE IF NOT EXISTS schema_versions (
             version    INTEGER PRIMARY KEY,
             applied_at TEXT    NOT NULL
         );",
    )?;

    // v1: base schema
    apply_migration(conn, 1, |tx| {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS commands (
                 id             INTEGER PRIMARY KEY AUTOINCREMENT,
                 timestamp_unix INTEGER NOT NULL,
                 timestamp_iso  TEXT    NOT NULL,
                 command        TEXT    NOT NULL,
                 cwd            TEXT    NOT NULL,
                 exit_code      INTEGER NOT NULL DEFAULT 0,
                 duration_ms    INTEGER NOT NULL DEFAULT 0,
                 shell          TEXT    NOT NULL DEFAULT 'unknown',
                 user           TEXT    NOT NULL DEFAULT '',
                 hostname       TEXT    NOT NULL DEFAULT '',
                 session_id     TEXT    NOT NULL DEFAULT ''
             );
             CREATE INDEX IF NOT EXISTS idx_commands_ts
                 ON commands(timestamp_unix DESC);
             CREATE INDEX IF NOT EXISTS idx_commands_cmd
                 ON commands(command);
             CREATE INDEX IF NOT EXISTS idx_commands_session
                 ON commands(session_id);

             CREATE TABLE IF NOT EXISTS pipeline_steps (
                 id           INTEGER PRIMARY KEY AUTOINCREMENT,
                 command_id   INTEGER NOT NULL REFERENCES commands(id) ON DELETE CASCADE,
                 step_index   INTEGER NOT NULL,
                 tool         TEXT    NOT NULL,
                 raw          TEXT    NOT NULL,
                 connector    TEXT    NOT NULL DEFAULT ''
             );
             CREATE INDEX IF NOT EXISTS idx_ps_command_id ON pipeline_steps(command_id);
             CREATE INDEX IF NOT EXISTS idx_ps_tool       ON pipeline_steps(tool);

             CREATE TABLE IF NOT EXISTS command_embeddings (
                 command_id  INTEGER PRIMARY KEY REFERENCES commands(id) ON DELETE CASCADE,
                 model       TEXT    NOT NULL,
                 embedding   BLOB    NOT NULL
             );",
        )?;
        Ok(())
    })?;

    // v2: gap_ms column on commands (with bootstrap guard for pre-ledger DBs).
    apply_migration(conn, 2, |tx| {
        let has_col: bool = tx.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('commands') WHERE name = 'gap_ms'",
            [],
            |r| r.get::<_, i64>(0),
        )? > 0;
        if !has_col {
            tx.execute(
                "ALTER TABLE commands ADD COLUMN gap_ms INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        Ok(())
    })?;

    // v3: composite indexes for failure-chain window queries and pipeline self-joins.
    apply_migration(conn, 3, |tx| {
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_commands_session_ts
                 ON commands(session_id, timestamp_unix, id);
             CREATE INDEX IF NOT EXISTS idx_ps_cmd_step
                 ON pipeline_steps(command_id, step_index);",
        )?;
        Ok(())
    })?;

    // v4: re-parse pipeline_steps so shell keywords (for/while/do/done/then/fi) and
    // improved wrapper specs clean existing corpora.
    apply_migration(conn, 4, reparse_all_pipeline_steps)?;

    // v5: millisecond-precision `timestamp_ms` for exact ordering of sub-second bursts,
    // plus re-parse `pipeline_steps` to remove pasted-code metacharacter junk.
    apply_migration(conn, 5, |tx| {
        let has_col: bool = tx.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('commands') WHERE name = 'timestamp_ms'",
            [],
            |r| r.get::<_, i64>(0),
        )? > 0;
        if !has_col {
            tx.execute(
                "ALTER TABLE commands ADD COLUMN timestamp_ms INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }
        tx.execute(
            "UPDATE commands SET timestamp_ms = timestamp_unix * 1000 WHERE timestamp_ms = 0",
            [],
        )?;
        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_commands_ts_ms
                 ON commands(timestamp_ms DESC, id DESC);
             CREATE INDEX IF NOT EXISTS idx_commands_session_ts_ms
                 ON commands(session_id, timestamp_ms, id);",
        )?;
        reparse_all_pipeline_steps(tx)?;
        Ok(())
    })?;

    Ok(())
}

fn reparse_all_pipeline_steps(tx: &rusqlite::Transaction<'_>) -> Result<()> {
    tx.execute("DELETE FROM pipeline_steps", [])?;
    let rows: Vec<(i64, String)> = {
        let mut stmt = tx.prepare("SELECT id, command FROM commands ORDER BY id ASC")?;
        let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        mapped.collect::<rusqlite::Result<_>>()?
    };
    for (cmd_id, cmd_text) in rows {
        let steps = crate::parse::parse_pipeline(&cmd_text);
        if !steps.is_empty() {
            insert_pipeline_steps(tx, cmd_id, &steps)?;
        }
    }
    Ok(())
}

/// Run a migration inside an IMMEDIATE transaction if it has not been recorded in
/// `schema_versions`. Rolls back automatically on failure.
fn apply_migration<F>(conn: &mut Connection, version: i64, migration: F) -> Result<()>
where
    F: FnOnce(&rusqlite::Transaction<'_>) -> Result<()>,
{
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let already_applied: bool = tx.query_row(
        "SELECT COUNT(*) FROM schema_versions WHERE version = ?1",
        params![version],
        |r| r.get::<_, i64>(0),
    )? > 0;

    if already_applied {
        return Ok(());
    }

    migration(&tx)?;

    let now = chrono::Utc::now().to_rfc3339();
    tx.execute(
        "INSERT OR IGNORE INTO schema_versions (version, applied_at) VALUES (?1, ?2)",
        params![version, now],
    )?;
    tx.commit()?;
    Ok(())
}

/// Returns `(version, applied_at)` pairs from the migration ledger, ascending.
pub(crate) fn schema_versions(conn: &Connection) -> Result<Vec<(i64, String)>> {
    let has_table: bool = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_versions'",
        [],
        |r| r.get::<_, i64>(0),
    )? > 0;
    if !has_table {
        return Ok(vec![]);
    }
    let mut stmt =
        conn.prepare("SELECT version, applied_at FROM schema_versions ORDER BY version ASC")?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
