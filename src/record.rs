use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandRecord {
    pub id: Option<i64>,
    pub timestamp_unix: i64,
    /// Millisecond-precision command start time (captured synchronously in the shell
    /// hook when available) so sub-second bursts preserve exact execution order.
    pub timestamp_ms: i64,
    pub timestamp_iso: String,
    pub command: String,
    pub cwd: String,
    pub exit_code: i64,
    pub duration_ms: i64,
    /// Milliseconds elapsed between the end of the previous command and the
    /// start of this one (idle + think time). 0 for the first command in a
    /// session or when the shell hook doesn't supply the value.
    pub gap_ms: i64,
    pub shell: String,
    pub user: String,
    pub hostname: String,
    pub session_id: String,
}

/// Metadata captured alongside a recorded command execution.
#[derive(Debug, Clone)]
pub struct RecordInput {
    pub command: String,
    pub cwd: String,
    pub exit_code: i64,
    pub duration_ms: i64,
    pub gap_ms: i64,
    /// Optional command start epoch in milliseconds (from shell hook `--started-at`).
    pub started_at_ms: Option<i64>,
    pub shell: String,
    pub user: String,
    pub hostname: String,
    pub session_id: String,
}

impl CommandRecord {
    pub fn from_input(input: RecordInput) -> Self {
        let now = Utc::now();
        let (timestamp_ms, timestamp_unix, timestamp_iso) = match input.started_at_ms {
            Some(ms) if ms > 0 => {
                let dt = DateTime::from_timestamp_millis(ms).unwrap_or(now);
                (ms, ms / 1000, dt.to_rfc3339())
            }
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
