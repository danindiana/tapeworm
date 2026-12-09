//! SQLite persistence, schema migrations, remediation, and analytical queries.

use crate::parse::PipelineStep;
use crate::record::CommandRecord;
use anyhow::{bail, Result};
use rusqlite::{params, Connection, OpenFlags, Row, TransactionBehavior};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CURRENT_SCHEMA_VERSION: i64 = 5;

const COMMAND_COLS: &str =
    "id, timestamp_unix, timestamp_ms, timestamp_iso, command, cwd, exit_code, duration_ms, gap_ms, shell, user, hostname, session_id";

const COMMAND_COLS_F: &str =
    "f.id, f.timestamp_unix, f.timestamp_ms, f.timestamp_iso, f.command, f.cwd, f.exit_code, f.duration_ms, f.gap_ms, f.shell, f.user, f.hostname, f.session_id";

const COMMAND_COLS_R: &str =
    "r.id, r.timestamp_unix, r.timestamp_ms, r.timestamp_iso, r.command, r.cwd, r.exit_code, r.duration_ms, r.gap_ms, r.shell, r.user, r.hostname, r.session_id";

/// Resolve database path with precedence: explicit `--db-path` > `$TAPEWORM_DB` > XDG data dir.
pub fn db_path(override_path: Option<&Path>) -> PathBuf {
    if let Some(p) = override_path {
        return p.to_path_buf();
    }
    if let Ok(env_p) = std::env::var("TAPEWORM_DB") {
        if !env_p.trim().is_empty() {
            return PathBuf::from(env_p);
        }
    }
    let mut p = dirs::data_local_dir().unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".local").join("share")
    });
    p.push("tapeworm");
    p.push("history.db");
    p
}

#[cfg(unix)]
fn tighten_permissions(db_file: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = db_file.parent() {
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    for suffix in ["", "-wal", "-shm"] {
        let mut os = db_file.as_os_str().to_os_string();
        os.push(suffix);
        let candidate = PathBuf::from(os);
        if candidate.exists() {
            let _ = std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600));
        }
    }
}

#[cfg(not(unix))]
fn tighten_permissions(_db_file: &Path) {}

/// Open (or create) the SQLite database, tighten Unix permissions (`0700`/`0600`),
/// configure WAL + busy timeout, and run pending migrations.
pub fn open(override_path: Option<&Path>) -> Result<Connection> {
    let path = db_path(override_path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut conn = Connection::open(&path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    migrate(&mut conn)?;
    tighten_permissions(&path);
    Ok(conn)
}

/// Open an existing database in read-only mode without creating files or running migrations.
/// Returns `Ok(None)` if the database file does not exist yet.
pub fn open_readonly(override_path: Option<&Path>) -> Result<Option<Connection>> {
    let path = db_path(override_path);
    if !path.exists() {
        return Ok(None);
    }
    let conn = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(5))?;
    Ok(Some(conn))
}

fn migrate(conn: &mut Connection) -> Result<()> {
    conn.execute_batch("PRAGMA foreign_keys=ON;")?;

    // Fast path (M7): read schema_versions without acquiring any write lock.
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

    // v5: millisecond-precision `timestamp_ms` for exact ordering of sub-second bursts (N1),
    // plus re-parse `pipeline_steps` to remove pasted-code metacharacter junk (N6).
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

/// Escape SQL LIKE metacharacters (`\`, `%`, `_`) for use with `ESCAPE '\'`.
fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// UTF-8 safe prefix slice of up to `n` Unicode scalar values.
fn prefix_chars(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

fn record_from_row(row: &Row<'_>, offset: usize) -> rusqlite::Result<CommandRecord> {
    Ok(CommandRecord {
        id: Some(row.get(offset)?),
        timestamp_unix: row.get(offset + 1)?,
        timestamp_ms: row.get(offset + 2)?,
        timestamp_iso: row.get(offset + 3)?,
        command: row.get(offset + 4)?,
        cwd: row.get(offset + 5)?,
        exit_code: row.get(offset + 6)?,
        duration_ms: row.get(offset + 7)?,
        gap_ms: row.get(offset + 8)?,
        shell: row.get(offset + 9)?,
        user: row.get(offset + 10)?,
        hostname: row.get(offset + 11)?,
        session_id: row.get(offset + 12)?,
    })
}

fn rows_to_records(
    stmt: &mut rusqlite::Statement<'_>,
    params: impl rusqlite::Params,
) -> Result<Vec<CommandRecord>> {
    let rows = stmt.query_map(params, |row| record_from_row(row, 0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Insert a command record and its parsed pipeline steps atomically in one transaction.
pub fn insert_with_steps(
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

pub fn insert(conn: &Connection, r: &CommandRecord) -> Result<i64> {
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

pub fn insert_pipeline_steps(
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

/// Resolve a session ID or prefix to a unique full session ID.
pub fn resolve_session_id(conn: &Connection, prefix: &str) -> Result<Option<String>> {
    if prefix.is_empty() {
        bail!("session ID prefix must not be empty");
    }
    let pattern = format!("{}%", escape_like(prefix));
    let mut stmt = conn.prepare(
        "SELECT DISTINCT session_id
         FROM commands
         WHERE session_id != '' AND session_id LIKE ?1 ESCAPE '\\'
         ORDER BY session_id ASC
         LIMIT 6",
    )?;
    let matches: Vec<String> = stmt
        .query_map(params![pattern], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;

    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches.into_iter().next().unwrap())),
        _ => {
            let preview: Vec<&str> = matches
                .iter()
                .take(5)
                .map(|s| prefix_chars(s, 12))
                .collect();
            bail!(
                "ambiguous session prefix '{}' matches multiple sessions ({}…); provide a longer prefix",
                prefix,
                preview.join(", ")
            )
        }
    }
}

/// Composable filter for querying `commands`.
#[derive(Debug, Default)]
pub struct CommandFilter<'a> {
    pub session_id: Option<&'a str>,
    pub since_unix: Option<i64>,
    pub pattern: Option<&'a str>,
    pub failures_only: bool,
    pub ascending: bool,
    pub limit: Option<usize>,
}

fn build_filter_sql(filter: &CommandFilter<'_>) -> (String, Vec<rusqlite::types::Value>) {
    let mut clauses: Vec<&str> = Vec::new();
    let mut bind_values: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(sid) = filter.session_id {
        clauses.push("session_id = ?");
        bind_values.push(rusqlite::types::Value::Text(sid.to_string()));
    }
    if let Some(ts) = filter.since_unix {
        clauses.push("timestamp_unix >= ?");
        bind_values.push(rusqlite::types::Value::Integer(ts));
    }
    if let Some(pat) = filter.pattern {
        clauses.push("command LIKE ? ESCAPE '\\'");
        bind_values.push(rusqlite::types::Value::Text(format!(
            "%{}%",
            escape_like(pat)
        )));
    }
    if filter.failures_only {
        clauses.push("exit_code != 0");
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    (where_sql, bind_values)
}

/// Execute a composable query against `commands`, applying all filters in SQL *before* `LIMIT`.
pub fn query_commands(conn: &Connection, filter: &CommandFilter<'_>) -> Result<Vec<CommandRecord>> {
    let (where_sql, mut bind_values) = build_filter_sql(filter);
    let order_sql = if filter.ascending {
        "ORDER BY timestamp_ms ASC, id ASC"
    } else {
        "ORDER BY timestamp_ms DESC, id DESC"
    };
    let limit_sql = if let Some(lim) = filter.limit {
        bind_values.push(rusqlite::types::Value::Integer(lim as i64));
        "LIMIT ?"
    } else {
        ""
    };

    let sql = format!("SELECT {COMMAND_COLS} FROM commands {where_sql} {order_sql} {limit_sql}");
    let mut stmt = conn.prepare(&sql)?;
    let params_vec: Vec<&dyn rusqlite::ToSql> = bind_values
        .iter()
        .map(|v| v as &dyn rusqlite::ToSql)
        .collect();
    rows_to_records(&mut stmt, params_vec.as_slice())
}

/// Stream matching commands in chronological order without buffering the full table in memory.
pub fn for_each_command<F>(conn: &Connection, filter: &CommandFilter<'_>, mut f: F) -> Result<()>
where
    F: FnMut(CommandRecord) -> Result<()>,
{
    let (where_sql, bind_values) = build_filter_sql(filter);
    let sql = format!(
        "SELECT {COMMAND_COLS} FROM commands {where_sql} ORDER BY timestamp_ms ASC, id ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let params_vec: Vec<&dyn rusqlite::ToSql> = bind_values
        .iter()
        .map(|v| v as &dyn rusqlite::ToSql)
        .collect();
    let rows = stmt.query_map(params_vec.as_slice(), |row| record_from_row(row, 0))?;
    for row in rows {
        f(row?)?;
    }
    Ok(())
}

// --- Remediation / retention commands (H1, N3, N4) ---

pub fn total_count(conn: &Connection) -> Result<usize> {
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM commands", [], |r| r.get(0))?;
    Ok(n.max(0) as usize)
}

/// Write a consistent standalone backup of the database via `VACUUM INTO`, with `0600` perms.
pub fn backup_into(conn: &Connection, dest: &Path) -> Result<()> {
    if dest.exists() {
        bail!("backup path already exists: {}", dest.display());
    }
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let dest_str = dest.to_string_lossy().to_string();
    conn.execute("VACUUM INTO ?1", params![dest_str])?;
    tighten_permissions(dest);
    Ok(())
}

fn compact_and_truncate_wal(conn: &Connection) -> Result<()> {
    conn.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")?;
    Ok(())
}

/// Find (and optionally delete + compact) commands matching substring `pattern`.
pub fn forget_matching(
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
pub fn prune_before(conn: &mut Connection, cutoff_unix: i64, dry_run: bool) -> Result<usize> {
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
pub fn rescan_redaction(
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
pub fn vacuum(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA secure_delete=ON;")?;
    compact_and_truncate_wal(conn)?;
    Ok(())
}

// --- Session queries ---

pub struct SessionSummary {
    pub session_id: String,
    pub start_unix: i64,
    pub end_unix: i64,
    pub cmd_count: i64,
    pub failure_count: i64,
    pub shell: String,
}

pub fn list_sessions(conn: &Connection, limit: usize) -> Result<Vec<SessionSummary>> {
    let mut stmt = conn.prepare(
        "SELECT
             session_id,
             MIN(timestamp_unix) as start_unix,
             MAX(timestamp_unix) as end_unix,
             COUNT(*)            as cmd_count,
             SUM(CASE WHEN exit_code != 0 THEN 1 ELSE 0 END) as failure_count,
             MAX(shell)          as shell
         FROM commands
         WHERE session_id != ''
         GROUP BY session_id
         ORDER BY start_unix DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit as i64], |row| {
        Ok(SessionSummary {
            session_id: row.get(0)?,
            start_unix: row.get(1)?,
            end_unix: row.get(2)?,
            cmd_count: row.get(3)?,
            failure_count: row.get(4)?,
            shell: row.get(5)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Commands that ran immediately after a non-zero exit within the same session.
/// Returns `(failed_cmd, recovery_cmd)` pairs ordered by failure time descending.
pub fn failure_chains(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<(CommandRecord, CommandRecord)>> {
    let sql = format!(
        "WITH ordered AS (
             SELECT
                 id,
                 exit_code,
                 LEAD(id) OVER (PARTITION BY session_id ORDER BY timestamp_ms ASC, id ASC) AS next_id
             FROM commands
             WHERE session_id != ''
         )
         SELECT {COMMAND_COLS_F}, {COMMAND_COLS_R}
         FROM ordered o
         JOIN commands f ON f.id = o.id
         JOIN commands r ON r.id = o.next_id
         WHERE o.exit_code != 0
           AND o.next_id IS NOT NULL
         ORDER BY f.timestamp_ms DESC, f.id DESC
         LIMIT ?1"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![limit as i64], |row| {
        Ok((record_from_row(row, 0)?, record_from_row(row, 13)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

// --- Archetype feature queries ---

/// Raw per-session stats returned from SQL (no tool entropy yet).
pub struct SessionRawStats {
    pub session_id: String,
    pub start_unix: i64,
    pub shell: String,
    pub cmd_count: i64,
    pub failure_rate: f64,
    pub mean_gap_ms: f64,
    pub max_gap_ms: i64,
    pub gap_variance: f64,
}

fn raw_stats_from_row(row: &Row<'_>) -> rusqlite::Result<SessionRawStats> {
    Ok(SessionRawStats {
        session_id: row.get(0)?,
        start_unix: row.get(1)?,
        shell: row.get(2)?,
        cmd_count: row.get(3)?,
        failure_rate: row.get(4)?,
        mean_gap_ms: row.get(5)?,
        max_gap_ms: row.get(6)?,
        gap_variance: row.get(7)?,
    })
}

const SESSION_RAW_STATS_SELECT: &str = "
    SELECT
        session_id,
        MIN(timestamp_unix) AS start_unix,
        MAX(shell)          AS shell,
        COUNT(*)            AS cmd_count,
        CAST(SUM(CASE WHEN exit_code != 0 THEN 1 ELSE 0 END) AS REAL)
            / COUNT(*)                                                  AS failure_rate,
        COALESCE(AVG(CASE WHEN gap_ms > 0 THEN CAST(gap_ms AS REAL) END), 0.0) AS mean_gap_ms,
        MAX(gap_ms)                                                     AS max_gap_ms,
        MAX(0.0, COALESCE(
            AVG(CASE WHEN gap_ms > 0 THEN CAST(gap_ms AS REAL) * CAST(gap_ms AS REAL) END)
            - AVG(CASE WHEN gap_ms > 0 THEN CAST(gap_ms AS REAL) END)
              * AVG(CASE WHEN gap_ms > 0 THEN CAST(gap_ms AS REAL) END),
            0.0))                                                       AS gap_variance
    FROM commands
";

/// Fetch per-session summary stats for the N most recent sessions.
pub fn session_raw_stats(conn: &Connection, limit: usize) -> Result<Vec<SessionRawStats>> {
    let sql = format!(
        "{SESSION_RAW_STATS_SELECT}
         WHERE session_id != ''
         GROUP BY session_id
         ORDER BY start_unix DESC
         LIMIT ?1"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![limit as i64], raw_stats_from_row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Fetch per-session stats for a single resolved exact session ID.
pub fn session_raw_stats_exact(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<SessionRawStats>> {
    let sql = format!(
        "{SESSION_RAW_STATS_SELECT}
         WHERE session_id = ?1
         GROUP BY session_id"
    );
    let mut stmt = conn.prepare(&sql)?;
    let result = stmt
        .query_map(params![session_id], raw_stats_from_row)?
        .next()
        .transpose()?;
    Ok(result)
}

/// Fetch `(session_id, tool, frequency)` triples for a given set of sessions.
pub fn session_tool_freqs(
    conn: &Connection,
    session_ids: &[&str],
) -> Result<HashMap<String, HashMap<String, i64>>> {
    if session_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let placeholders = session_ids
        .iter()
        .enumerate()
        .map(|(i, _)| format!("?{}", i + 1))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT c.session_id, ps.tool, COUNT(*) AS freq
         FROM commands c
         JOIN pipeline_steps ps ON ps.command_id = c.id
         WHERE c.session_id IN ({placeholders}) AND ps.tool != ''
         GROUP BY c.session_id, ps.tool"
    );
    let mut stmt = conn.prepare(&sql)?;
    let params_vec: Vec<&dyn rusqlite::ToSql> = session_ids
        .iter()
        .map(|s| s as &dyn rusqlite::ToSql)
        .collect();
    let rows = stmt.query_map(params_vec.as_slice(), |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    let mut out: HashMap<String, HashMap<String, i64>> = HashMap::new();
    for row in rows {
        let (sid, tool, freq) = row?;
        out.entry(sid).or_default().insert(tool, freq);
    }
    Ok(out)
}

// --- Stats queries (supporting optional --since / --session filters) ---

pub struct StatsSummary {
    pub total: i64,
    pub avg_ms: f64,
    pub top_commands: Vec<(String, i64)>,
    pub hourly: Vec<(i64, i64)>,
}

pub fn stats_summary(
    conn: &Connection,
    filter: &CommandFilter<'_>,
    top_limit: usize,
) -> Result<StatsSummary> {
    let (where_sql, bind_values) = build_filter_sql(filter);
    let params_vec: Vec<&dyn rusqlite::ToSql> = bind_values
        .iter()
        .map(|v| v as &dyn rusqlite::ToSql)
        .collect();

    let (total, avg_ms): (i64, f64) = conn.query_row(
        &format!("SELECT COUNT(*), COALESCE(AVG(duration_ms), 0.0) FROM commands {where_sql}"),
        params_vec.as_slice(),
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let mut top_binds = bind_values.clone();
    top_binds.push(rusqlite::types::Value::Integer(top_limit as i64));
    let top_params: Vec<&dyn rusqlite::ToSql> = top_binds
        .iter()
        .map(|v| v as &dyn rusqlite::ToSql)
        .collect();
    let top_commands = {
        let mut stmt = conn.prepare(&format!(
            "SELECT command, COUNT(*) as cnt
             FROM commands {where_sql}
             GROUP BY command
             ORDER BY cnt DESC
             LIMIT ?"
        ))?;
        let rows = stmt.query_map(top_params.as_slice(), |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };

    let hourly = {
        let mut stmt = conn.prepare(&format!(
            "SELECT CAST(strftime('%H', datetime(timestamp_unix, 'unixepoch', 'localtime')) AS INTEGER) as hr,
                    COUNT(*) as cnt
             FROM commands {where_sql}
             GROUP BY hr
             ORDER BY hr ASC"
        ))?;
        let rows = stmt.query_map(params_vec.as_slice(), |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };

    Ok(StatsSummary {
        total,
        avg_ms,
        top_commands,
        hourly,
    })
}

/// Returns `(version, applied_at)` pairs from the migration ledger, ascending.
pub fn schema_versions(conn: &Connection) -> Result<Vec<(i64, String)>> {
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

pub fn top_tools(conn: &Connection, limit: usize) -> Result<Vec<(String, i64)>> {
    let mut stmt = conn.prepare(
        "SELECT tool, COUNT(*) as cnt
         FROM pipeline_steps
         WHERE tool != ''
         GROUP BY tool
         ORDER BY cnt DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit as i64], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Top consecutive tool pairs connected by a bare `|`.
pub fn top_bigrams(conn: &Connection, limit: usize) -> Result<Vec<(String, String, i64)>> {
    let mut stmt = conn.prepare(
        "SELECT a.tool, b.tool, COUNT(*) as cnt
         FROM pipeline_steps a
         JOIN pipeline_steps b
           ON b.command_id = a.command_id
          AND b.step_index = a.step_index + 1
         WHERE a.connector = '|'
           AND a.tool != ''
           AND b.tool != ''
         GROUP BY a.tool, b.tool
         ORDER BY cnt DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit as i64], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Top full pipeline patterns preserving connector fidelity (e.g. `grep | awk && sed`).
///
/// Requires SQLite ≥ 3.44 for ordered `GROUP_CONCAT(... ORDER BY ...)` — guaranteed by
/// `rusqlite`'s `bundled` feature (SQLite 3.45.x).
pub fn top_pipelines(conn: &Connection, limit: usize) -> Result<Vec<(String, i64)>> {
    let mut stmt = conn.prepare(
        "SELECT pattern, COUNT(*) as cnt
         FROM (
             SELECT command_id,
                    GROUP_CONCAT(
                        CASE WHEN next_tool IS NOT NULL AND connector != ''
                             THEN tool || ' ' || connector
                             ELSE tool
                        END,
                        ' ' ORDER BY step_index
                    ) as pattern
             FROM (
                 SELECT command_id, step_index, tool, connector,
                        LEAD(tool) OVER (PARTITION BY command_id ORDER BY step_index) as next_tool
                 FROM pipeline_steps
                 WHERE tool != ''
             )
             GROUP BY command_id
             HAVING COUNT(*) > 1
         )
         GROUP BY pattern
         ORDER BY cnt DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit as i64], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

// --- Embedding functions ---

pub fn insert_embedding(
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

/// Returns `(command_id, command_text, cwd)` for commands lacking an embedding for `model`.
pub fn get_unembedded(
    conn: &Connection,
    model: &str,
    limit: usize,
) -> Result<Vec<(i64, String, String)>> {
    let lim = if limit == 0 { i64::MAX } else { limit as i64 };
    let mut stmt = conn.prepare(
        "SELECT c.id, c.command, c.cwd
         FROM commands c
         WHERE NOT EXISTS (
             SELECT 1 FROM command_embeddings e
             WHERE e.command_id = c.id AND e.model = ?1
         )
         ORDER BY c.id ASC
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![model, lim], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Load all embeddings matching `model` for semantic search.
pub fn get_all_embeddings(
    conn: &Connection,
    model: &str,
) -> Result<Vec<crate::semantic::EmbeddingEntry>> {
    let mut stmt = conn.prepare(
        "SELECT command_id, embedding
         FROM command_embeddings
         WHERE model = ?1
         ORDER BY command_id ASC",
    )?;
    let rows = stmt.query_map(params![model], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    let entries = rows
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .map(|(id, blob)| crate::semantic::EmbeddingEntry {
            command_id: id,
            embedding: crate::embed::blob_to_vec(&blob),
        })
        .collect();
    Ok(entries)
}

/// Fetch specific command records by their IDs (for displaying search results).
pub fn get_commands_by_ids(conn: &Connection, ids: &[i64]) -> Result<Vec<CommandRecord>> {
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let placeholders: String = ids
        .iter()
        .enumerate()
        .map(|(i, _)| format!("?{}", i + 1))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("SELECT {COMMAND_COLS} FROM commands WHERE id IN ({placeholders})");
    let mut stmt = conn.prepare(&sql)?;
    let params_vec: Vec<&dyn rusqlite::ToSql> =
        ids.iter().map(|id| id as &dyn rusqlite::ToSql).collect();
    rows_to_records(&mut stmt, params_vec.as_slice())
}

/// One directed edge in the tool transition graph.
pub struct ToolEdge {
    pub from: String,
    pub to: String,
    pub connector: String,
    pub weight: i64,
}

/// Returns weighted directed edges between consecutive pipeline tools.
pub fn tool_transitions(
    conn: &Connection,
    edge_filter: &str,
    min_weight: i64,
    limit: usize,
) -> Result<Vec<ToolEdge>> {
    let connector_clause = match edge_filter {
        "pipe" => "AND a.connector = '|'",
        "seq" => "AND a.connector IN ('&&', '||', ';')",
        _ => "",
    };
    let sql = format!(
        "SELECT a.tool, b.tool, a.connector, COUNT(*) AS weight
         FROM pipeline_steps a
         JOIN pipeline_steps b
             ON b.command_id = a.command_id
            AND b.step_index = a.step_index + 1
         WHERE a.tool != '' AND b.tool != ''
         {connector_clause}
         GROUP BY a.tool, b.tool, a.connector
         HAVING weight >= ?1
         ORDER BY weight DESC
         LIMIT ?2"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![min_weight, limit as i64], |row| {
        Ok(ToolEdge {
            from: row.get(0)?,
            to: row.get(1)?,
            connector: row.get(2)?,
            weight: row.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Fetch pipeline steps for commands containing `<REDACTED>`, optionally bounded by
/// `since_unix` and `limit` (most recent matching commands first, steps in order).
pub fn tainted_step_rows(
    conn: &Connection,
    since_unix: Option<i64>,
    limit: Option<usize>,
) -> Result<Vec<crate::taint::StepRow>> {
    let mut bind_values: Vec<rusqlite::types::Value> = Vec::new();
    let since_clause = if let Some(ts) = since_unix {
        bind_values.push(rusqlite::types::Value::Integer(ts));
        "AND c.timestamp_unix >= ?"
    } else {
        ""
    };
    let limit_clause = if let Some(lim) = limit {
        bind_values.push(rusqlite::types::Value::Integer(lim as i64));
        "LIMIT ?"
    } else {
        ""
    };

    let sql = format!(
        "WITH target_cmds AS (
             SELECT c.id
             FROM commands c
             WHERE EXISTS (
                 SELECT 1 FROM pipeline_steps ps
                 WHERE ps.command_id = c.id AND ps.raw LIKE '%<REDACTED>%'
             )
             {since_clause}
             ORDER BY c.timestamp_ms DESC, c.id DESC
             {limit_clause}
         )
         SELECT c.id, c.command, c.timestamp_iso,
                ps.step_index, ps.tool, ps.raw, ps.connector
         FROM commands c
         JOIN target_cmds t ON t.id = c.id
         JOIN pipeline_steps ps ON ps.command_id = c.id
         ORDER BY c.timestamp_ms DESC, c.id DESC, ps.step_index ASC"
    );

    let mut stmt = conn.prepare(&sql)?;
    let params_vec: Vec<&dyn rusqlite::ToSql> = bind_values
        .iter()
        .map(|v| v as &dyn rusqlite::ToSql)
        .collect();
    let rows = stmt.query_map(params_vec.as_slice(), |row| {
        Ok(crate::taint::StepRow {
            command_id: row.get(0)?,
            command_text: row.get(1)?,
            timestamp_iso: row.get(2)?,
            step_index: row.get(3)?,
            tool: row.get(4)?,
            raw: row.get(5)?,
            connector: row.get(6)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_pipeline;
    use crate::record::RecordInput;

    fn mem() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn).unwrap();
        conn
    }

    fn make_record(
        cmd: &str,
        ts: i64,
        exit_code: i64,
        gap_ms: i64,
        session: &str,
    ) -> CommandRecord {
        CommandRecord::from_input(RecordInput {
            command: cmd.to_string(),
            cwd: "/tmp".to_string(),
            exit_code,
            duration_ms: 10,
            gap_ms,
            started_at_ms: Some(ts * 1000),
            shell: "zsh".to_string(),
            user: "tester".to_string(),
            hostname: "host".to_string(),
            session_id: session.to_string(),
        })
    }

    fn mem_legacy_with_gap_ms() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE commands (
                 id             INTEGER PRIMARY KEY AUTOINCREMENT,
                 timestamp_unix INTEGER NOT NULL,
                 timestamp_iso  TEXT    NOT NULL,
                 command        TEXT    NOT NULL,
                 cwd            TEXT    NOT NULL,
                 exit_code      INTEGER NOT NULL DEFAULT 0,
                 duration_ms    INTEGER NOT NULL DEFAULT 0,
                 gap_ms         INTEGER NOT NULL DEFAULT 0,
                 shell          TEXT    NOT NULL DEFAULT 'unknown',
                 user           TEXT    NOT NULL DEFAULT '',
                 hostname       TEXT    NOT NULL DEFAULT '',
                 session_id     TEXT    NOT NULL DEFAULT ''
             );
             CREATE TABLE pipeline_steps (
                 id           INTEGER PRIMARY KEY AUTOINCREMENT,
                 command_id   INTEGER NOT NULL,
                 step_index   INTEGER NOT NULL,
                 tool         TEXT    NOT NULL,
                 raw          TEXT    NOT NULL,
                 connector    TEXT    NOT NULL DEFAULT ''
             );
             CREATE TABLE command_embeddings (
                 command_id  INTEGER PRIMARY KEY,
                 model       TEXT    NOT NULL,
                 embedding   BLOB    NOT NULL
             );",
        )
        .unwrap();
        conn
    }

    #[test]
    fn fresh_migrate_records_all_versions() {
        let conn = mem();
        let versions = schema_versions(&conn).unwrap();
        assert_eq!(versions.len(), CURRENT_SCHEMA_VERSION as usize);
        assert_eq!(versions.last().unwrap().0, CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn migrate_is_idempotent() {
        let mut conn = mem();
        migrate(&mut conn).unwrap();
        let versions = schema_versions(&conn).unwrap();
        assert_eq!(versions.len(), CURRENT_SCHEMA_VERSION as usize);
    }

    #[test]
    fn bootstrap_legacy_db_with_gap_ms() {
        let mut conn = mem_legacy_with_gap_ms();
        migrate(&mut conn).unwrap();
        let versions = schema_versions(&conn).unwrap();
        assert_eq!(versions.len(), CURRENT_SCHEMA_VERSION as usize);
    }

    #[test]
    fn v4_migration_reparses_shell_keywords_out_of_pipeline_steps() {
        let mut conn = mem_legacy_with_gap_ms();
        conn.execute(
            "INSERT INTO commands (timestamp_unix, timestamp_iso, command, cwd)
             VALUES (100, '2026-03-26T00:00:00Z', 'for i in 1 2; do echo $i; done', '/tmp')",
            [],
        )
        .unwrap();
        // Simulate old pre-v4 stale pipeline_steps with `for`/`do`/`done`
        conn.execute(
            "INSERT INTO pipeline_steps (command_id, step_index, tool, raw, connector)
             VALUES (1, 0, 'for', 'for i in 1 2', ';'), (1, 1, 'do', 'do echo $i', ';'), (1, 2, 'done', 'done', '')",
            [],
        )
        .unwrap();
        migrate(&mut conn).unwrap();
        let tools = top_tools(&conn, 10).unwrap();
        assert_eq!(tools, vec![("echo".to_string(), 1)]);
    }

    #[test]
    fn gap_ms_column_present_after_fresh_migrate() {
        let conn = mem();
        let has_col: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('commands') WHERE name = 'gap_ms'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .unwrap();
        assert!(has_col);
    }

    #[test]
    fn insert_and_composable_query_filters() {
        let conn = mem();
        insert(&conn, &make_record("bad_cmd", 100, 1, 0, "sess-aaa")).unwrap();
        for i in 0..5 {
            insert(
                &conn,
                &make_record(&format!("ok_{i}"), 200 + i, 0, 1000, "sess-aaa"),
            )
            .unwrap();
        }
        insert(&conn, &make_record("other_fail", 300, 2, 0, "sess-bbb")).unwrap();

        let fails = query_commands(
            &conn,
            &CommandFilter {
                session_id: Some("sess-aaa"),
                failures_only: true,
                limit: Some(2),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(fails.len(), 1);
        assert_eq!(fails[0].command, "bad_cmd");

        let matched = query_commands(
            &conn,
            &CommandFilter {
                session_id: Some("sess-aaa"),
                since_unix: Some(202),
                pattern: Some("ok_"),
                limit: Some(10),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(matched.len(), 3);
        assert_eq!(matched[0].command, "ok_4");

        insert(&conn, &make_record("okX9", 250, 0, 0, "sess-aaa")).unwrap();
        let literal_underscore = query_commands(
            &conn,
            &CommandFilter {
                pattern: Some("ok_"),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(literal_underscore.iter().all(|r| r.command.contains("ok_")));
    }

    #[test]
    fn resolve_session_id_unique_ambiguous_and_multibyte_safe() {
        let conn = mem();
        insert(&conn, &make_record("ls", 100, 0, 0, "abc11111-0000")).unwrap();
        insert(&conn, &make_record("pwd", 101, 0, 0, "abc22222-0000")).unwrap();
        // Multi-byte UTF-8 crossing byte index 12 (H6 regression test)
        insert(&conn, &make_record("ls", 102, 0, 0, "aa123456789あ1")).unwrap();
        insert(&conn, &make_record("ls", 103, 0, 0, "aa123456789あ2")).unwrap();

        assert_eq!(
            resolve_session_id(&conn, "abc1").unwrap().as_deref(),
            Some("abc11111-0000")
        );
        assert!(resolve_session_id(&conn, "abc").is_err());
        assert!(resolve_session_id(&conn, "aa").is_err()); // must not panic!
        assert_eq!(resolve_session_id(&conn, "zzz").unwrap(), None);
        assert!(resolve_session_id(&conn, "").is_err());
        assert_eq!(resolve_session_id(&conn, "%").unwrap(), None);
    }

    #[test]
    fn forget_prune_and_rescan_redaction() {
        let mut conn = mem();
        let leaked = "curl -u admin:hunter2 https://api.example.com";
        let id_leaked = insert_with_steps(
            &mut conn,
            &make_record(leaked, 100, 0, 0, "s1"),
            &parse_pipeline(leaked),
        )
        .unwrap();
        insert_embedding(&conn, id_leaked, "nomic", &[1.0, 0.0]).unwrap();
        insert(&conn, &make_record("old_cmd", 50, 0, 0, "s1")).unwrap();
        insert(&conn, &make_record("keep_cmd", 500, 0, 0, "s1")).unwrap();

        // Dry-run rescan detects leak without modifying DB
        let dry_changes = rescan_redaction(&mut conn, true).unwrap();
        assert_eq!(dry_changes.len(), 1);
        assert_eq!(
            dry_changes[0].2,
            "curl -u admin:<REDACTED> https://api.example.com"
        );

        // Real rescan scrubs command, refreshes pipeline_steps, drops stale embedding
        let applied = rescan_redaction(&mut conn, false).unwrap();
        assert_eq!(applied.len(), 1);
        assert!(get_all_embeddings(&conn, "nomic").unwrap().is_empty());
        assert!(rescan_redaction(&mut conn, true).unwrap().is_empty());

        // Prune commands older than ts 100 (dry-run then apply)
        assert_eq!(prune_before(&mut conn, 100, true).unwrap(), 1);
        assert_eq!(prune_before(&mut conn, 100, false).unwrap(), 1);
        assert_eq!(prune_before(&mut conn, 100, true).unwrap(), 0);

        // Forget by substring (dry-run then apply)
        assert_eq!(
            forget_matching(&mut conn, "api.example.com", true)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            forget_matching(&mut conn, "api.example.com", false)
                .unwrap()
                .len(),
            1
        );
        let remaining = query_commands(&conn, &CommandFilter::default()).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].command, "keep_cmd");
    }

    #[test]
    fn failure_chains_pairs_immediate_next_in_same_session() {
        let conn = mem();
        insert(&conn, &make_record("cargo build", 100, 101, 0, "s1")).unwrap();
        insert(&conn, &make_record("other session", 101, 0, 0, "s2")).unwrap();
        insert(&conn, &make_record("vim src/main.rs", 102, 0, 2000, "s1")).unwrap();
        insert(&conn, &make_record("cargo test", 103, 1, 1000, "s1")).unwrap();

        let chains = failure_chains(&conn, 10).unwrap();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].0.command, "cargo build");
        assert_eq!(chains[0].1.command, "vim src/main.rs");
    }

    #[test]
    fn gap_variance_excludes_zero_gaps() {
        let conn = mem();
        insert(&conn, &make_record("a", 100, 0, 0, "s1")).unwrap();
        insert(&conn, &make_record("b", 105, 0, 5000, "s1")).unwrap();
        insert(&conn, &make_record("c", 110, 0, 5000, "s1")).unwrap();

        let stats = session_raw_stats_exact(&conn, "s1").unwrap().unwrap();
        assert!((stats.mean_gap_ms - 5000.0).abs() < 1e-6);
        assert!(stats.gap_variance.abs() < 1e-6);
    }

    #[test]
    fn top_pipelines_preserves_connectors_and_drops_trailing_empty_step() {
        let mut conn = mem();
        let cmd1 = "grep foo | sort && uniq";
        insert_with_steps(
            &mut conn,
            &make_record(cmd1, 100, 0, 0, "s1"),
            &parse_pipeline(cmd1),
        )
        .unwrap();
        let cmd2 = "ls | grep foo && FOO=bar";
        insert_with_steps(
            &mut conn,
            &make_record(cmd2, 101, 0, 0, "s1"),
            &parse_pipeline(cmd2),
        )
        .unwrap();

        let pipes = top_pipelines(&conn, 10).unwrap();
        let pats: Vec<&str> = pipes.iter().map(|(p, _)| p.as_str()).collect();
        assert!(pats.contains(&"grep | sort && uniq"));
        assert!(pats.contains(&"ls | grep"));
    }

    #[test]
    fn tainted_step_rows_respects_limit_and_since() {
        let mut conn = mem();
        for (ts, cmd) in [
            (100, "curl --token <REDACTED> https://a"),
            (200, "curl --token <REDACTED> https://b"),
            (300, "curl --token <REDACTED> https://c"),
        ] {
            insert_with_steps(
                &mut conn,
                &make_record(cmd, ts, 0, 0, "s1"),
                &parse_pipeline(cmd),
            )
            .unwrap();
        }
        let rows = tainted_step_rows(&conn, Some(150), Some(1)).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].command_text.contains("https://c"));
    }

    #[test]
    fn embeddings_are_scoped_by_model() {
        let conn = mem();
        let id1 = insert(&conn, &make_record("cargo test", 100, 0, 0, "s1")).unwrap();
        let id2 = insert(&conn, &make_record("git status", 101, 0, 0, "s1")).unwrap();
        insert_embedding(&conn, id1, "model-a", &[1.0, 0.0]).unwrap();
        insert_embedding(&conn, id2, "model-b", &[0.0, 1.0]).unwrap();

        let only_a = get_all_embeddings(&conn, "model-a").unwrap();
        assert_eq!(only_a.len(), 1);
        assert_eq!(only_a[0].command_id, id1);

        let pending_for_a = get_unembedded(&conn, "model-a", 0).unwrap();
        assert_eq!(pending_for_a.len(), 1);
        assert_eq!(pending_for_a[0].0, id2);
    }

    #[cfg(unix)]
    #[test]
    fn open_sets_restrictive_unix_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("tapeworm_perm_test_{}", uuid::Uuid::new_v4()));
        let db_file = dir.join("history.db");
        let _conn = open(Some(&db_file)).unwrap();
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(&db_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn subsecond_timestamp_ms_orders_out_of_order_inserts_and_failure_chains() {
        let conn = mem();
        // Simulate detached `record` processes finishing out of order inside the SAME second:
        // Execution order: c1 (1000.100, fail) -> c2 (1000.250, ok) -> c3 (1000.400, ok)
        // DB insertion order: c3, c1, c2
        for (cmd, ms, exit) in [
            ("c3", 1_000_400, 0),
            ("c1", 1_000_100, 1),
            ("c2", 1_000_250, 0),
        ] {
            let r = CommandRecord::from_input(RecordInput {
                command: cmd.to_string(),
                cwd: "/tmp".to_string(),
                exit_code: exit,
                duration_ms: 5,
                gap_ms: 150,
                started_at_ms: Some(ms),
                shell: "zsh".to_string(),
                user: "t".to_string(),
                hostname: "h".to_string(),
                session_id: "burst-s".to_string(),
            });
            insert(&conn, &r).unwrap();
        }

        let ordered = query_commands(
            &conn,
            &CommandFilter {
                session_id: Some("burst-s"),
                ascending: true,
                ..Default::default()
            },
        )
        .unwrap();
        let names: Vec<&str> = ordered.iter().map(|r| r.command.as_str()).collect();
        assert_eq!(names, vec!["c1", "c2", "c3"]);

        // failure_chains must pair c1 with c2 (not c3 or nothing)
        let chains = failure_chains(&conn, 10).unwrap();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].0.command, "c1");
        assert_eq!(chains[0].1.command, "c2");
    }

    #[test]
    fn backup_into_creates_valid_copy() {
        let dir = std::env::temp_dir().join(format!("tapeworm_bak_test_{}", uuid::Uuid::new_v4()));
        let db_file = dir.join("history.db");
        let bak_file = dir.join("history.bak.db");
        let conn = open(Some(&db_file)).unwrap();
        insert(&conn, &make_record("important_cmd", 100, 0, 0, "s1")).unwrap();
        backup_into(&conn, &bak_file).unwrap();
        assert!(bak_file.exists());
        let bak_conn = Connection::open(&bak_file).unwrap();
        assert_eq!(total_count(&bak_conn).unwrap(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
