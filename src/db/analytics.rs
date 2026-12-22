//! Analytical SQL queries: sessions, failure chains, archetypes, stats, tools, pipelines, graphs.

use super::query::{build_filter_sql, CommandFilter};
use super::{limit_to_i64, record_from_row, COMMAND_COLS_F, COMMAND_COLS_R, SQLITE_IN_CHUNK};
use crate::record::CommandRecord;
use anyhow::Result;
use rusqlite::{params, Connection, Row};
use std::collections::HashMap;

pub(crate) struct SessionSummary {
    pub(crate) session_id: String,
    pub(crate) start_unix: i64,
    pub(crate) end_unix: i64,
    pub(crate) cmd_count: i64,
    pub(crate) failure_count: i64,
    pub(crate) shell: String,
}

pub(crate) fn list_sessions(conn: &Connection, limit: usize) -> Result<Vec<SessionSummary>> {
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
    let rows = stmt.query_map(params![limit_to_i64(limit)], |row| {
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
pub(crate) fn failure_chains(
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
    let rows = stmt.query_map(params![limit_to_i64(limit)], |row| {
        Ok((record_from_row(row, 0)?, record_from_row(row, 13)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Raw per-session stats returned from SQL (no tool entropy yet).
pub(crate) struct SessionRawStats {
    pub(crate) session_id: String,
    pub(crate) start_unix: i64,
    pub(crate) shell: String,
    pub(crate) cmd_count: i64,
    pub(crate) failure_rate: f64,
    pub(crate) mean_gap_ms: f64,
    pub(crate) max_gap_ms: i64,
    pub(crate) gap_variance: f64,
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
pub(crate) fn session_raw_stats(conn: &Connection, limit: usize) -> Result<Vec<SessionRawStats>> {
    let sql = format!(
        "{SESSION_RAW_STATS_SELECT}
         WHERE session_id != ''
         GROUP BY session_id
         ORDER BY start_unix DESC
         LIMIT ?1"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![limit_to_i64(limit)], raw_stats_from_row)?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Fetch per-session stats for a single resolved exact session ID.
pub(crate) fn session_raw_stats_exact(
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

/// Fetch `(session_id, tool, frequency)` triples for a given set of sessions
/// (chunked to stay within SQLite bind-parameter limits).
pub(crate) fn session_tool_freqs(
    conn: &Connection,
    session_ids: &[&str],
) -> Result<HashMap<String, HashMap<String, i64>>> {
    if session_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut out: HashMap<String, HashMap<String, i64>> = HashMap::new();
    for chunk in session_ids.chunks(SQLITE_IN_CHUNK) {
        let placeholders = chunk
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
        let params_vec: Vec<&dyn rusqlite::ToSql> =
            chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let rows = stmt.query_map(params_vec.as_slice(), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (sid, tool, freq) = row?;
            out.entry(sid).or_default().insert(tool, freq);
        }
    }
    Ok(out)
}

pub(crate) struct StatsSummary {
    pub(crate) total: i64,
    pub(crate) avg_ms: f64,
    pub(crate) top_commands: Vec<(String, i64)>,
    pub(crate) hourly: Vec<(i64, i64)>,
}

pub(crate) fn stats_summary(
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
    top_binds.push(rusqlite::types::Value::Integer(limit_to_i64(top_limit)));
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

    // Guard against NULL `hr` if a corrupt/out-of-range `timestamp_unix` exists in the table.
    let hourly = {
        let mut stmt = conn.prepare(&format!(
            "SELECT CAST(strftime('%H', datetime(timestamp_unix, 'unixepoch', 'localtime')) AS INTEGER) as hr,
                    COUNT(*) as cnt
             FROM commands {where_sql}
             GROUP BY hr
             HAVING hr IS NOT NULL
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

pub(crate) fn top_tools(conn: &Connection, limit: usize) -> Result<Vec<(String, i64)>> {
    let mut stmt = conn.prepare(
        "SELECT tool, COUNT(*) as cnt
         FROM pipeline_steps
         WHERE tool != ''
         GROUP BY tool
         ORDER BY cnt DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit_to_i64(limit)], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Top consecutive tool pairs connected by a bare `|`.
pub(crate) fn top_bigrams(conn: &Connection, limit: usize) -> Result<Vec<(String, String, i64)>> {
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
    let rows = stmt.query_map(params![limit_to_i64(limit)], |row| {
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
pub(crate) fn top_pipelines(conn: &Connection, limit: usize) -> Result<Vec<(String, i64)>> {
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
    let rows = stmt.query_map(params![limit_to_i64(limit)], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// One directed edge in the tool transition graph.
pub(crate) struct ToolEdge {
    pub(crate) from: String,
    pub(crate) to: String,
    pub(crate) connector: String,
    pub(crate) weight: i64,
}

/// Returns weighted directed edges between consecutive pipeline tools.
pub(crate) fn tool_transitions(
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
    let rows = stmt.query_map(params![min_weight, limit_to_i64(limit)], |row| {
        Ok(ToolEdge {
            from: row.get(0)?,
            to: row.get(1)?,
            connector: row.get(2)?,
            weight: row.get(3)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
