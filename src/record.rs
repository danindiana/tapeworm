use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CommandRecord {
    pub(crate) id: Option<i64>,
    pub(crate) timestamp_unix: i64,
    /// Millisecond-precision command start time (captured synchronously in the shell
    /// hook when available) so sub-second bursts preserve exact execution order.
    pub(crate) timestamp_ms: i64,
    pub(crate) timestamp_iso: String,
    pub(crate) command: String,
    pub(crate) cwd: String,
    pub(crate) exit_code: i64,
    pub(crate) duration_ms: i64,
    /// Milliseconds elapsed between the end of the previous command and the
    /// start of this one (idle + think time). 0 for the first command in a
    /// session or when the shell hook doesn't supply the value.
    pub(crate) gap_ms: i64,
    pub(crate) shell: String,
    pub(crate) user: String,
    pub(crate) hostname: String,
    pub(crate) session_id: String,
}

/// Metadata captured alongside a recorded command execution.
#[derive(Debug, Clone)]
pub(crate) struct RecordInput {
    pub(crate) command: String,
    pub(crate) cwd: String,
    pub(crate) exit_code: i64,
    pub(crate) duration_ms: i64,
    pub(crate) gap_ms: i64,
    /// Optional command start epoch in milliseconds (from shell hook `--started-at`).
    pub(crate) started_at_ms: Option<i64>,
    pub(crate) shell: String,
    pub(crate) user: String,
    pub(crate) hostname: String,
    pub(crate) session_id: String,
}

impl CommandRecord {
    pub(crate) fn from_input(input: RecordInput) -> Self {
        let now = Utc::now();
        let (timestamp_ms, timestamp_unix, timestamp_iso) = match input.started_at_ms {
            Some(ms) if ms > 0 => match DateTime::from_timestamp_millis(ms) {
                Some(dt) => (ms, ms / 1000, dt.to_rfc3339()),
                None => (now.timestamp_millis(), now.timestamp(), now.to_rfc3339()),
            },
            _ => (now.timestamp_millis(), now.timestamp(), now.to_rfc3339()),
        };
        Self {
            id: None,
            timestamp_unix,
            timestamp_ms,
            timestamp_iso,
            command: input.command,
            cwd: input.cwd,
            exit_code: input.exit_code,
            duration_ms: input.duration_ms,
            gap_ms: input.gap_ms,
            shell: input.shell,
            user: input.user,
            hostname: input.hostname,
            session_id: input.session_id,
        }
    }
}
