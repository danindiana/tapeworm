//! SQLite persistence, schema migrations, and analytical queries.

use crate::parse::PipelineStep;
use crate::record::CommandRecord;
use anyhow::{bail, Result};
use rusqlite::{params, Connection, OpenFlags, Row, TransactionBehavior};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

const COMMAND_COLS: &str =
    "id, timestamp_unix, timestamp_iso, command, cwd, exit_code, duration_ms, gap_ms, shell, user, hostname, session_id";

const COMMAND_COLS_F: &str =
    "f.id, f.timestamp_unix, f.timestamp_iso, f.command, f.cwd, f.exit_code, f.duration_ms, f.gap_ms, f.shell, f.user, f.hostname, f.session_id";

const COMMAND_COLS_R: &str =
    "r.id, r.timestamp_unix, r.timestamp_iso, r.command, r.cwd, r.exit_code, r.duration_ms, r.gap_ms, r.shell, r.user, r.hostname, r.session_id";

pub fn db_path() -> PathBuf {
    let mut p = dirs::data_local_dir().unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".local").join("share")
    });
    p.push("tapeworm");
    p.push("history.db");
    p
}

/// Open (or create) the SQLite database, configure WAL + busy timeout, and run pending migrations.
pub fn open() -> Result<Connection> {
    let path = db_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut conn = Connection::open(&path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    migrate(&mut conn)?;
    Ok(conn)
}

/// Open an existing database in read-only mode without creating files or running migrations.
/// Returns `Ok(None)` if the database file does not exist yet.
pub fn open_readonly() -> Result<Option<Connection>> {
    let path = db_path();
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
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA foreign_keys=ON;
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

    // v2: gap_ms column on commands.
    // Bootstrap guard: existing DBs that already have gap_ms (added before the ledger)
    // skip the ALTER rather than failing with "duplicate column".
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

fn record_from_row(row: &Row<'_>, offset: usize) -> rusqlite::Result<CommandRecord> {
    Ok(CommandRecord {
        id:             Some(row.get(offset)?),
        timestamp_unix: row.get(offset + 1)?,
        timestamp_iso:  row.get(offset + 2)?,
        command:        row.get(offset + 3)?,
        cwd:            row.get(offset + 4)?,
        exit_code:      row.get(offset + 5)?,
        duration_ms:    row.get(offset + 6)?,
        gap_ms:         row.get(offset + 7)?,
        shell:          row.get(offset + 8)?,
        user:           row.get(offset + 9)?,
        hostname:       row.get(offset + 10)?,
        session_id:     row.get(offset + 11)?,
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
         (timestamp_unix, timestamp_iso, command, cwd, exit_code,
          duration_ms, gap_ms, shell, user, hostname, session_id)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            r.timestamp_unix,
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
///
/// - Returns `Ok(None)` if no session matches.
/// - Returns `Err(...)` if the prefix is empty or matches multiple sessions.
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
                .map(|s| &s[..s.len().min(12)])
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

/// Execute a composable query against `commands`, applying all filters in SQL
/// *before* `LIMIT`.
pub fn query_commands(conn: &Connection, filter: &CommandFilter<'_>) -> Result<Vec<CommandRecord>> {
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

    let order_sql = if filter.ascending {
        "ORDER BY timestamp_unix ASC, id ASC"
    } else {
        "ORDER BY timestamp_unix DESC, id DESC"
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

/// Stream all commands in chronological order without buffering the entire table in memory.
pub fn for_each_command<F>(conn: &Connection, mut f: F) -> Result<()>
where
    F: FnMut(CommandRecord) -> Result<()>,
{
    let sql = format!("SELECT {COMMAND_COLS} FROM commands ORDER BY timestamp_unix ASC, id ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |row| record_from_row(row, 0))?;
    for row in rows {
        f(row?)?;
    }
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
            session_id:    row.get(0)?,
            start_unix:    row.get(1)?,
            end_unix:      row.get(2)?,
            cmd_count:     row.get(3)?,
            failure_count: row.get(4)?,
            shell:         row.get(5)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Commands that ran immediately after a non-zero exit within the same session.
/// Returns (failed_cmd, recovery_cmd) pairs ordered by failure time descending.
pub fn failure_chains(conn: &Connection, limit: usize) -> Result<Vec<(CommandRecord, CommandRecord)>> {
    let sql = format!(
        "WITH ordered AS (
             SELECT
                 id,
                 exit_code,
                 LEAD(id) OVER (PARTITION BY session_id ORDER BY timestamp_unix ASC, id ASC) AS next_id
             FROM commands
             WHERE session_id != ''
         )
         SELECT {COMMAND_COLS_F}, {COMMAND_COLS_R}
         FROM ordered o
         JOIN commands f ON f.id = o.id
         JOIN commands r ON r.id = o.next_id
         WHERE o.exit_code != 0
           AND o.next_id IS NOT NULL
         ORDER BY f.timestamp_unix DESC, f.id DESC
         LIMIT ?1"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![limit as i64], |row| {
        Ok((record_from_row(row, 0)?, record_from_row(row, 12)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

// --- Archetype feature queries ---

/// Raw per-session stats returned from SQL (no tool entropy yet).
pub struct SessionRawStats {
    pub session_id:   String,
    pub start_unix:   i64,
    pub shell:        String,
    pub cmd_count:    i64,
    pub failure_rate: f64,
    pub mean_gap_ms:  f64,   // 0.0 when all gap_ms are 0
    pub max_gap_ms:   i64,
    pub gap_variance: f64,   // population variance over gap_ms > 0; 0 when no gap data
}

fn raw_stats_from_row(row: &Row<'_>) -> rusqlite::Result<SessionRawStats> {
    Ok(SessionRawStats {
        session_id:   row.get(0)?,
        start_unix:   row.get(1)?,
        shell:        row.get(2)?,
        cmd_count:    row.get(3)?,
        failure_rate: row.get(4)?,
        mean_gap_ms:  row.get(5)?,
        max_gap_ms:   row.get(6)?,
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
pub fn session_raw_stats_exact(conn: &Connection, session_id: &str) -> Result<Option<SessionRawStats>> {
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

/// Fetch (session_id, tool, frequency) triples for a given set of sessions.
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

pub fn top_commands(conn: &Connection, limit: usize) -> Result<Vec<(String, i64)>> {
    let mut stmt = conn.prepare(
        "SELECT command, COUNT(*) as cnt
         FROM commands
         GROUP BY command
         ORDER BY cnt DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit as i64], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn hourly_distribution(conn: &Connection) -> Result<Vec<(i64, i64)>> {
    let mut stmt = conn.prepare(
        "SELECT CAST(strftime('%H', datetime(timestamp_unix, 'unixepoch', 'localtime')) AS INTEGER) as hr,
                COUNT(*) as cnt
         FROM commands
         GROUP BY hr
         ORDER BY hr ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Returns (version, applied_at) pairs from the migration ledger, ascending.
/// Returns an empty Vec if the `schema_versions` table does not exist yet.
pub fn schema_versions(conn: &Connection) -> Result<Vec<(i64, String)>> {
    let has_table: bool = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_versions'",
        [],
        |r| r.get::<_, i64>(0),
    )? > 0;
    if !has_table {
        return Ok(vec![]);
    }
    let mut stmt = conn.prepare(
        "SELECT version, applied_at FROM schema_versions ORDER BY version ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn total_count(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM commands", [], |r| r.get(0))?)
}

pub fn avg_duration(conn: &Connection) -> Result<f64> {
    Ok(conn.query_row(
        "SELECT AVG(duration_ms) FROM commands",
        [],
        |r| r.get::<_, Option<f64>>(0).map(|v| v.unwrap_or(0.0)),
    )?)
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
/// Uses SQLite 3.44+ ordered `GROUP_CONCAT` and suppresses trailing connectors when
/// an empty-tool step was filtered out.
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
        Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?))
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
    let params_vec: Vec<&dyn rusqlite::ToSql> = ids
        .iter()
        .map(|id| id as &dyn rusqlite::ToSql)
        .collect();
    rows_to_records(&mut stmt, params_vec.as_slice())
}

/// One directed edge in the tool transition graph.
pub struct ToolEdge {
    pub from:      String,
    pub to:        String,
    pub connector: String,
    pub weight:    i64,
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
        "seq"  => "AND a.connector IN ('&&', '||', ';')",
        _      => "",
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
            from:      row.get(0)?,
            to:        row.get(1)?,
            connector: row.get(2)?,
            weight:    row.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Fetch all pipeline steps for every command that contains at least one
/// `<REDACTED>` token. Rows are ordered by `(command_id, step_index)`.
pub fn tainted_step_rows(conn: &Connection) -> Result<Vec<crate::taint::StepRow>> {
    let mut stmt = conn.prepare(
        "SELECT c.id, c.command, c.timestamp_iso,
                ps.step_index, ps.tool, ps.raw, ps.connector
         FROM commands c
         JOIN pipeline_steps ps ON ps.command_id = c.id
         WHERE c.id IN (
             SELECT DISTINCT command_id
             FROM pipeline_steps
             WHERE raw LIKE '%<REDACTED>%'
         )
         ORDER BY c.id, ps.step_index",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(crate::taint::StepRow {
            command_id:    row.get(0)?,
            command_text:  row.get(1)?,
            timestamp_iso: row.get(2)?,
            step_index:    row.get(3)?,
            tool:          row.get(4)?,
            raw:           row.get(5)?,
            connector:     row.get(6)?,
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

    fn make_record(cmd: &str, ts: i64, exit_code: i64, gap_ms: i64, session: &str) -> CommandRecord {
        let mut r = CommandRecord::from_input(RecordInput {
            command:     cmd.to_string(),
            cwd:         "/tmp".to_string(),
            exit_code,
            duration_ms: 10,
            gap_ms,
            shell:       "zsh".to_string(),
            user:        "tester".to_string(),
            hostname:    "host".to_string(),
            session_id:  session.to_string(),
        });
        r.timestamp_unix = ts;
        r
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
        assert_eq!(versions.len(), 3, "expected v1, v2, v3 in ledger");
        assert_eq!(versions[0].0, 1);
        assert_eq!(versions[1].0, 2);
        assert_eq!(versions[2].0, 3);
    }

    #[test]
    fn migrate_is_idempotent() {
        let mut conn = mem();
        migrate(&mut conn).unwrap();
        let versions = schema_versions(&conn).unwrap();
        assert_eq!(versions.len(), 3);
    }

    #[test]
    fn bootstrap_legacy_db_with_gap_ms() {
        let mut conn = mem_legacy_with_gap_ms();
        migrate(&mut conn).unwrap();
        let versions = schema_versions(&conn).unwrap();
        assert_eq!(versions.len(), 3);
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
    fn migrate_before_ledger_then_again_is_safe() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS commands (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 timestamp_unix INTEGER NOT NULL,
                 timestamp_iso TEXT NOT NULL,
                 command TEXT NOT NULL,
                 cwd TEXT NOT NULL,
                 exit_code INTEGER NOT NULL DEFAULT 0,
                 duration_ms INTEGER NOT NULL DEFAULT 0,
                 shell TEXT NOT NULL DEFAULT 'unknown',
                 user TEXT NOT NULL DEFAULT '',
                 hostname TEXT NOT NULL DEFAULT '',
                 session_id TEXT NOT NULL DEFAULT ''
             );",
        )
        .unwrap();
        migrate(&mut conn).unwrap();
        let versions = schema_versions(&conn).unwrap();
        assert_eq!(versions.len(), 3);
    }

    #[test]
    fn insert_and_composable_query_filters() {
        let conn = mem();
        // Insert 1 old failure and 5 newer successes
        insert(&conn, &make_record("bad_cmd", 100, 1, 0, "sess-aaa")).unwrap();
        for i in 0..5 {
            insert(&conn, &make_record(&format!("ok_{i}"), 200 + i, 0, 1000, "sess-aaa")).unwrap();
        }
        insert(&conn, &make_record("other_fail", 300, 2, 0, "sess-bbb")).unwrap();

        // failures_only must filter BEFORE limit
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

        // Composing session + since_unix + pattern (with literal `_` escaped!)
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
        assert_eq!(matched.len(), 3); // ok_2, ok_3, ok_4
        assert_eq!(matched[0].command, "ok_4");

        // Verify `_` does not act as single-char wildcard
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
    fn resolve_session_id_unique_and_ambiguous() {
        let conn = mem();
        insert(&conn, &make_record("ls", 100, 0, 0, "abc11111-0000")).unwrap();
        insert(&conn, &make_record("pwd", 101, 0, 0, "abc22222-0000")).unwrap();

        assert_eq!(
            resolve_session_id(&conn, "abc1").unwrap().as_deref(),
            Some("abc11111-0000")
        );
        assert!(resolve_session_id(&conn, "abc").is_err(), "ambiguous prefix should error");
        assert_eq!(resolve_session_id(&conn, "zzz").unwrap(), None);
        assert!(resolve_session_id(&conn, "").is_err());
        // Wildcard chars must be escaped
        assert_eq!(resolve_session_id(&conn, "%").unwrap(), None);
    }

    #[test]
    fn failure_chains_pairs_immediate_next_in_same_session() {
        let conn = mem();
        insert(&conn, &make_record("cargo build", 100, 101, 0, "s1")).unwrap();
        insert(&conn, &make_record("other session", 101, 0, 0, "s2")).unwrap();
        insert(&conn, &make_record("vim src/main.rs", 102, 0, 2000, "s1")).unwrap();
        insert(&conn, &make_record("cargo test", 103, 1, 1000, "s1")).unwrap(); // last cmd, no recovery

        let chains = failure_chains(&conn, 10).unwrap();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].0.command, "cargo build");
        assert_eq!(chains[0].1.command, "vim src/main.rs");
    }

    #[test]
    fn gap_variance_excludes_zero_gaps() {
        let conn = mem();
        // First cmd has gap_ms = 0; next two have identical gap_ms = 5000.
        // Variance over gap_ms > 0 must be 0.0 (not polluted by the 0!).
        insert(&conn, &make_record("a", 100, 0, 0, "s1")).unwrap();
        insert(&conn, &make_record("b", 105, 0, 5000, "s1")).unwrap();
        insert(&conn, &make_record("c", 110, 0, 5000, "s1")).unwrap();

        let stats = session_raw_stats_exact(&conn, "s1").unwrap().unwrap();
        assert!((stats.mean_gap_ms - 5000.0).abs() < 1e-6);
        assert!(stats.gap_variance.abs() < 1e-6, "expected 0 variance, got {}", stats.gap_variance);
    }

    #[test]
    fn top_pipelines_preserves_connectors_and_drops_trailing_empty_step() {
        let mut conn = mem();
        let cmd1 = "grep foo | sort && uniq";
        insert_with_steps(&mut conn, &make_record(cmd1, 100, 0, 0, "s1"), &parse_pipeline(cmd1)).unwrap();
        let cmd2 = "ls | grep foo && FOO=bar";
        insert_with_steps(&mut conn, &make_record(cmd2, 101, 0, 0, "s1"), &parse_pipeline(cmd2)).unwrap();

        let pipes = top_pipelines(&conn, 10).unwrap();
        let pats: Vec<&str> = pipes.iter().map(|(p, _)| p.as_str()).collect();
        assert!(pats.contains(&"grep | sort && uniq"), "got: {:?}", pats);
        assert!(pats.contains(&"ls | grep"), "dangling connector should be stripped, got: {:?}", pats);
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
}
