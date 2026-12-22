//! SQLite persistence, schema migrations, remediation, and analytical queries.

mod analytics;
mod query;
mod schema;
mod write;

#[cfg(test)]
mod tests;

pub(crate) use analytics::{
    failure_chains, list_sessions, session_raw_stats, session_raw_stats_exact, session_tool_freqs,
    stats_summary, tool_transitions, top_bigrams, top_pipelines, top_tools, SessionRawStats,
    SessionSummary, ToolEdge,
};
pub(crate) use query::{
    for_each_command, get_all_embeddings, get_commands_by_ids, get_unembedded, query_commands,
    resolve_session_id, tainted_step_rows, total_count, CommandFilter,
};
pub(crate) use schema::schema_versions;
pub(crate) use write::{
    backup_into, forget_matching, insert_embedding, insert_with_steps, prune_before,
    rescan_redaction, vacuum,
};

use crate::record::CommandRecord;
use anyhow::Result;
use rusqlite::{Connection, OpenFlags, Row};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(super) const COMMAND_COLS: &str =
    "id, timestamp_unix, timestamp_ms, timestamp_iso, command, cwd, exit_code, duration_ms, gap_ms, shell, user, hostname, session_id";

pub(super) const COMMAND_COLS_F: &str =
    "f.id, f.timestamp_unix, f.timestamp_ms, f.timestamp_iso, f.command, f.cwd, f.exit_code, f.duration_ms, f.gap_ms, f.shell, f.user, f.hostname, f.session_id";

pub(super) const COMMAND_COLS_R: &str =
    "r.id, r.timestamp_unix, r.timestamp_ms, r.timestamp_iso, r.command, r.cwd, r.exit_code, r.duration_ms, r.gap_ms, r.shell, r.user, r.hostname, r.session_id";

/// Chunk size for `IN (?1, ?2, ...)` queries so we stay well under SQLite's bind-parameter limit.
pub(super) const SQLITE_IN_CHUNK: usize = 500;

/// Safely convert a `usize` row limit to a non-negative `i64` for SQLite `LIMIT ?`.
/// Prevents `usize::MAX as i64` from wrapping to `-1` (which SQLite interprets as unlimited).
#[inline]
pub(super) fn limit_to_i64(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

/// Resolve database path with precedence: explicit `--db-path` > `$TAPEWORM_DB` > XDG data dir.
pub(crate) fn db_path(override_path: Option<&Path>) -> PathBuf {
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
pub(super) fn tighten_permissions(db_file: &Path) {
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
pub(super) fn tighten_permissions(_db_file: &Path) {}

/// Open (or create) the SQLite database, tighten Unix permissions (`0700`/`0600`),
/// configure WAL + busy timeout, and run pending migrations.
pub(crate) fn open(override_path: Option<&Path>) -> Result<Connection> {
    let path = db_path(override_path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut conn = Connection::open(&path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    schema::migrate(&mut conn)?;
    tighten_permissions(&path);
    Ok(conn)
}

/// Open an existing database in strict read-only mode without creating files or running migrations.
/// Enforces read-only at both the VFS (`SQLITE_OPEN_READ_ONLY`) and SQL (`PRAGMA query_only=ON`)
/// layers. Returns `Ok(None)` if the database file does not exist yet.
pub(crate) fn open_readonly(override_path: Option<&Path>) -> Result<Option<Connection>> {
    let path = db_path(override_path);
    if !path.exists() {
        return Ok(None);
    }
    let conn = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch("PRAGMA query_only=ON;")?;
    Ok(Some(conn))
}

/// Escape SQL LIKE metacharacters (`\`, `%`, `_`) for use with `ESCAPE '\'`.
pub(super) fn escape_like(s: &str) -> String {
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
pub(super) fn prefix_chars(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

pub(super) fn record_from_row(row: &Row<'_>, offset: usize) -> rusqlite::Result<CommandRecord> {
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

pub(super) fn rows_to_records(
    stmt: &mut rusqlite::Statement<'_>,
    params: impl rusqlite::Params,
) -> Result<Vec<CommandRecord>> {
    let rows = stmt.query_map(params, |row| record_from_row(row, 0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
