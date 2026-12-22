//! Composable read queries for commands, embeddings, session resolution, and taint rows.

use super::{
    escape_like, limit_to_i64, prefix_chars, record_from_row, rows_to_records, COMMAND_COLS,
    SQLITE_IN_CHUNK,
};
use crate::record::CommandRecord;
use anyhow::{bail, Result};
use rusqlite::{params, Connection};

/// Composable filter for querying `commands`.
#[derive(Debug, Default)]
pub(crate) struct CommandFilter<'a> {
    pub(crate) session_id: Option<&'a str>,
    pub(crate) since_unix: Option<i64>,
    pub(crate) pattern: Option<&'a str>,
    pub(crate) failures_only: bool,
    pub(crate) ascending: bool,
    pub(crate) limit: Option<usize>,
}

pub(super) fn build_filter_sql(filter: &CommandFilter<'_>) -> (String, Vec<rusqlite::types::Value>) {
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

/// Resolve a session ID or prefix to a unique full session ID.
pub(crate) fn resolve_session_id(conn: &Connection, prefix: &str) -> Result<Option<String>> {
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

    match matches.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(only.clone())),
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

/// Execute a composable query against `commands`, applying all filters in SQL *before* `LIMIT`.
pub(crate) fn query_commands(
    conn: &Connection,
    filter: &CommandFilter<'_>,
) -> Result<Vec<CommandRecord>> {
    let (where_sql, mut bind_values) = build_filter_sql(filter);
    let order_sql = if filter.ascending {
        "ORDER BY timestamp_ms ASC, id ASC"
    } else {
        "ORDER BY timestamp_ms DESC, id DESC"
    };
    let limit_sql = if let Some(lim) = filter.limit {
        bind_values.push(rusqlite::types::Value::Integer(limit_to_i64(lim)));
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
pub(crate) fn for_each_command<F>(
    conn: &Connection,
    filter: &CommandFilter<'_>,
    mut f: F,
) -> Result<()>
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

pub(crate) fn total_count(conn: &Connection) -> Result<usize> {
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM commands", [], |r| r.get(0))?;
    Ok(n.max(0) as usize)
}

/// Returns `(command_id, command_text, cwd)` for commands lacking an embedding for `model`.
pub(crate) fn get_unembedded(
    conn: &Connection,
    model: &str,
    limit: usize,
) -> Result<Vec<(i64, String, String)>> {
    let lim = if limit == 0 {
        i64::MAX
    } else {
        limit_to_i64(limit)
    };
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
pub(crate) fn get_all_embeddings(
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

/// Fetch specific command records by their IDs (chunked to stay within SQLite bind limits).
pub(crate) fn get_commands_by_ids(conn: &Connection, ids: &[i64]) -> Result<Vec<CommandRecord>> {
    if ids.is_empty() {
        return Ok(vec![]);
    }
    let mut out = Vec::with_capacity(ids.len());
    for chunk in ids.chunks(SQLITE_IN_CHUNK) {
        let placeholders: String = chunk
            .iter()
            .enumerate()
            .map(|(i, _)| format!("?{}", i + 1))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!("SELECT {COMMAND_COLS} FROM commands WHERE id IN ({placeholders})");
        let mut stmt = conn.prepare(&sql)?;
        let params_vec: Vec<&dyn rusqlite::ToSql> =
            chunk.iter().map(|id| id as &dyn rusqlite::ToSql).collect();
        out.extend(rows_to_records(&mut stmt, params_vec.as_slice())?);
    }
    Ok(out)
}

/// Fetch pipeline steps for commands containing `<REDACTED>`, optionally bounded by
/// `since_unix` and `limit` (most recent matching commands first, steps in order).
pub(crate) fn tainted_step_rows(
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
        bind_values.push(rusqlite::types::Value::Integer(limit_to_i64(lim)));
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
