use chrono::Utc;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandRecord {
    pub id: Option<i64>,
    pub timestamp_unix: i64,
    pub timestamp_iso: String,
    pub command: String,
    pub cwd: String,
    pub exit_code: i64,
    pub duration_ms: i64,
    /// Milliseconds elapsed between the end of the previous command and the
    /// start of this one (idle + think time).  0 for the first command in a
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
    pub shell: String,
    pub user: String,
    pub hostname: String,
    pub session_id: String,
}

impl CommandRecord {
    pub fn from_input(input: RecordInput) -> Self {
        let now = Utc::now();
        Self {
            id: None,
            timestamp_unix: now.timestamp(),
            timestamp_iso: now.to_rfc3339(),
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
