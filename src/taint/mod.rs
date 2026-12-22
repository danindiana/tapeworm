//! Forward taint analysis on shell pipelines.
//!
//! Given a pipeline like:
//!     curl --token <REDACTED> | jq .result | tee output.json
//!
//! Each step is classified with a [`TaintLabel`]:
//!
//! | Label           | Meaning                                                          |
//! |-----------------|------------------------------------------------------------------|
//! | Clean           | No tainted data involved                                         |
//! | CredentialUse   | Has `<REDACTED>` args; tool sends secret externally (curl, ssh…) |
//! | TaintSource     | Has `<REDACTED>` args; stdout may carry secret data downstream   |
//! | Propagated      | Receives tainted stdin via `\|`; passes it through               |
//! | NetworkSink     | Receives tainted stdin via `\|`; sends it to network             |
//! | FileSink        | Receives tainted stdin via `\|`; writes it to disk               |
//! | ProcessSink     | Receives tainted stdin via `\|`; spawns subprocesses with it     |
//! | Discarded       | Receives tainted stdin via `\|`; output is metadata (taint stops)|
//! | ResponseSink    | Clean file-writing step following a `CredentialUse` via `\|`     |

mod detect;

#[cfg(test)]
mod tests;

use detect::{
    extract_output_proc_subs, extract_redacted_subshells, has_file_redirect, has_output_flag,
    tee_writes_file,
};

const MAX_SUBSHELL_TAINT_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq)]
enum TaintBehavior {
    /// stdout ≈ f(stdin): secret flows through — grep, head, jq, sed, awk, …
    Passthrough,
    /// stdout is metadata about stdin, not the data itself — wc, sha256sum, diff, …
    Discard,
    /// Sends data to an external endpoint; stdout is the response — curl, ssh, mysql, …
    NetworkSink,
    /// Writes data to disk; stdout is typically empty — dd, cp, rsync, …
    FileSink,
    /// Invokes subprocesses with stdin-derived arguments — xargs, parallel
    ProcessSink,
}

fn tool_behavior(tool: &str) -> TaintBehavior {
    match tool {
        // Passthrough — output is a transformation or subset of input
        "cat" | "grep" | "egrep" | "fgrep" | "rg" | "ripgrep" | "head" | "tail" | "sort"
        | "uniq" | "tee" | "less" | "more" | "most" | "cut" | "tr" | "sed" | "awk" | "gawk"
        | "mawk" | "jq" | "yq" | "xmlstarlet" | "xml" | "python" | "python3" | "perl" | "ruby"
        | "node" | "nodejs" | "sh" | "bash" | "zsh" | "dash" | "fish" | "strings" | "column"
        | "fmt" | "fold" | "expand" | "unexpand" | "rev" | "tac" | "paste" | "join" | "comm"
        | "base64" | "xxd" | "od" | "hexdump" | "gzip" | "gunzip" | "zcat" | "zgrep" | "bzip2"
        | "bunzip2" | "xz" | "unxz" | "lz4" | "zstd" | "pv" | "mbuffer" | "buffer" | "openssl"
        | "gpg" | "gpg2" | "iconv" | "uni2ascii" | "tput" => TaintBehavior::Passthrough,

        // Discard — output is about the data, not the data itself
        "wc" | "md5sum" | "sha1sum" | "sha224sum" | "sha256sum" | "sha384sum" | "sha512sum"
        | "b2sum" | "cksum" | "sum" | "diff" | "cmp" | "sdiff" | "wdiff" | "stat" | "file"
        | "du" => TaintBehavior::Discard,

        // Network sinks — consume stdin/args, send to external endpoint, stdout = response
        "curl" | "wget" | "http" | "httpie" | "fetch" | "aria2c" | "nc" | "netcat" | "ncat"
        | "socat" | "ssh" | "scp" | "sftp" | "ftp" | "ftps" | "telnet" | "rsh" | "rlogin"
        | "rcp" | "mysql" | "psql" | "sqlite3" | "redis-cli" | "mongo" | "mongosh" | "influx"
        | "clickhouse-client" | "mail" | "sendmail" | "mutt" | "msmtp" | "swaks" | "s3cmd"
        | "aws" | "gsutil" | "az" | "slack" | "notify-send" => TaintBehavior::NetworkSink,

        // File sinks — write to disk; stdout is empty or filename
        "dd" | "cp" | "mv" | "install" | "rsync" => TaintBehavior::FileSink,

        // Process sinks — spawn subprocesses with data as arguments
        "xargs" | "parallel" | "rush" => TaintBehavior::ProcessSink,

        // Conservative default: propagate (sound over-approximation)
        _ => TaintBehavior::Passthrough,
    }
}

/// Classification of a single pipeline step after taint propagation.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum TaintLabel {
    /// No tainted data involved.
    Clean,
    /// Step has `<REDACTED>` args; tool sends secret to network/disk/process.
    /// Stdout is NOT the secret, so taint does not propagate downstream.
    CredentialUse,
    /// Step has `<REDACTED>` args; stdout may carry secret data downstream.
    TaintSource,
    /// Receives tainted stdin via `|`; tool passes data through.
    Propagated,
    /// Receives tainted stdin via `|`; tool sends data to external network. ⚠
    NetworkSink,
    /// Receives tainted stdin via `|`; tool writes data to disk. ⚠
    FileSink,
    /// Receives tainted stdin via `|`; tool spawns subprocesses with tainted args. ⚠
    ProcessSink,
    /// Receives tainted stdin via `|`; tool discards data content (taint terminates).
    Discarded,
    /// Structural concern: a file-writing step follows a `CredentialUse` step in the
    /// same pipeline. Taint did NOT propagate, but the authenticated response is persisted.
    ResponseSink,
}

impl TaintLabel {
    /// True if this label represents a sink reached (flagged with `⚠`).
    /// `CredentialUse` alone (e.g. a standalone `curl --token <REDACTED>`) is NOT a sink.
    pub(crate) fn is_warning(&self) -> bool {
        matches!(
            self,
            TaintLabel::NetworkSink
                | TaintLabel::FileSink
                | TaintLabel::ProcessSink
                | TaintLabel::ResponseSink
        )
    }

    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            TaintLabel::Clean => "CLEAN",
            TaintLabel::CredentialUse => "CREDENTIAL-USE",
            TaintLabel::TaintSource => "TAINT-SOURCE",
            TaintLabel::Propagated => "PROPAGATED",
            TaintLabel::NetworkSink => "NETWORK-SINK",
            TaintLabel::FileSink => "FILE-SINK",
            TaintLabel::ProcessSink => "PROCESS-SINK",
            TaintLabel::Discarded => "DISCARDED",
            TaintLabel::ResponseSink => "RESPONSE-SINK",
        }
    }

    fn warning_severity(&self) -> u8 {
        match self {
            TaintLabel::NetworkSink => 4,
            TaintLabel::ProcessSink => 3,
            TaintLabel::FileSink => 2,
            TaintLabel::ResponseSink => 1,
            _ => 0,
        }
    }
}

pub(crate) struct AnnotatedStep {
    pub(crate) step_index: i64,
    pub(crate) tool: String,
    pub(crate) raw: String,
    #[allow(dead_code)]
    pub(crate) connector: String,
    pub(crate) label: TaintLabel,
}

pub(crate) struct TaintedPipeline {
    pub(crate) command_text: String,
    pub(crate) timestamp_iso: String,
    pub(crate) steps: Vec<AnnotatedStep>,
}

/// A raw row returned from the database query (one step per row, joined with command).
pub(crate) struct StepRow {
    pub(crate) command_id: i64,
    pub(crate) command_text: String,
    pub(crate) timestamp_iso: String,
    pub(crate) step_index: i64,
    pub(crate) tool: String,
    pub(crate) raw: String,
    pub(crate) connector: String,
}

/// Returns true if this step writes its stdin/output to a file on disk.
fn is_response_writer(tool: &str, raw: &str) -> bool {
    if has_file_redirect(raw) {
        return true;
    }
    match tool_behavior(tool) {
        TaintBehavior::FileSink => true,
        _ => (tool == "tee" && tee_writes_file(raw)) || has_output_flag(tool, raw),
    }
}

/// Analyze an inner subshell command string and return the highest-severity warning sink, if any.
fn highest_inner_sink(cmd: &str, initial_stdin_tainted: bool, depth: usize) -> Option<TaintLabel> {
    if depth >= MAX_SUBSHELL_TAINT_DEPTH {
        return None;
    }
    let parsed = crate::parse::parse_pipeline(cmd);
    if parsed.is_empty() {
        return None;
    }
    let rows: Vec<StepRow> = parsed
        .into_iter()
        .map(|s| StepRow {
            command_id: 0,
            command_text: String::new(),
            timestamp_iso: String::new(),
            step_index: s.index as i64,
            tool: s.tool,
            raw: s.raw,
            connector: s.connector,
        })
        .collect();
    let labels = annotate_inner(&rows, initial_stdin_tainted, depth + 1);
    labels
        .into_iter()
        .filter(TaintLabel::is_warning)
        .max_by_key(TaintLabel::warning_severity)
}

/// Annotate a sequence of pipeline steps (for one command, ordered by step_index).
pub(super) fn annotate(steps: &[StepRow]) -> Vec<TaintLabel> {
    annotate_inner(steps, false, 0)
}

fn annotate_inner(
    steps: &[StepRow],
    initial_stdin_tainted: bool,
    depth: usize,
) -> Vec<TaintLabel> {
    let mut labels = Vec::with_capacity(steps.len());
    let mut stdin_tainted = initial_stdin_tainted;

    for step in steps {
        let has_redacted = step.raw.contains("<REDACTED>");
        let behavior = tool_behavior(&step.tool);

        let mut label = if has_redacted {
            match behavior {
                TaintBehavior::NetworkSink => {
                    if stdin_tainted {
                        TaintLabel::NetworkSink
                    } else {
                        TaintLabel::CredentialUse
                    }
                }
                TaintBehavior::FileSink => {
                    if stdin_tainted {
                        TaintLabel::FileSink
                    } else {
                        TaintLabel::CredentialUse
                    }
                }
                TaintBehavior::ProcessSink => {
                    if stdin_tainted {
                        TaintLabel::ProcessSink
                    } else {
                        TaintLabel::CredentialUse
                    }
                }
                _ => {
                    let inner_sink = extract_redacted_subshells(&step.raw)
                        .into_iter()
                        .filter_map(|sub| highest_inner_sink(sub, false, depth))
                        .max_by_key(TaintLabel::warning_severity);
                    if let Some(sink) = inner_sink {
                        sink
                    } else if is_response_writer(&step.tool, &step.raw) {
                        TaintLabel::FileSink
                    } else {
                        TaintLabel::TaintSource
                    }
                }
            }
        } else if stdin_tainted {
            match behavior {
                TaintBehavior::Passthrough => {
                    if is_response_writer(&step.tool, &step.raw) {
                        TaintLabel::FileSink
                    } else {
                        TaintLabel::Propagated
                    }
                }
                TaintBehavior::Discard => TaintLabel::Discarded,
                TaintBehavior::NetworkSink => TaintLabel::NetworkSink,
                TaintBehavior::FileSink => TaintLabel::FileSink,
                TaintBehavior::ProcessSink => TaintLabel::ProcessSink,
            }
        } else {
            TaintLabel::Clean
        };

        // Escalate if tainted stdin (or a tainted source step) feeds an output process substitution `>(...)`.
        let feeds_proc_sub = stdin_tainted || label == TaintLabel::TaintSource;
        if feeds_proc_sub {
            let proc_subs = extract_output_proc_subs(&step.raw);
            if !proc_subs.is_empty() {
                let proc_sink = proc_subs
                    .into_iter()
                    .map(|sub| {
                        highest_inner_sink(sub, true, depth).unwrap_or(TaintLabel::ProcessSink)
                    })
                    .max_by_key(TaintLabel::warning_severity);
                if let Some(sink) = proc_sink {
                    if sink.warning_severity() > label.warning_severity() {
                        label = sink;
                    }
                }
            }
        }

        // `tee` writes to disk/proc-sub AND mirrors stdin to stdout, so taint keeps flowing.
        let stdout_tainted = matches!(label, TaintLabel::TaintSource | TaintLabel::Propagated)
            || (step.tool == "tee" && (stdin_tainted || has_redacted));
        stdin_tainted = stdout_tainted && step.connector == "|";

        labels.push(label);
    }

    labels
}

/// Group raw DB rows by command_id, run `annotate()` on each group, and return
/// only pipelines that have at least one non-Clean step.
pub(crate) fn build_tainted_pipelines(rows: Vec<StepRow>) -> Vec<TaintedPipeline> {
    let mut pipelines: Vec<TaintedPipeline> = Vec::new();
    let mut i = 0;
    while i < rows.len() {
        let cid = rows[i].command_id;
        let j = rows[i..]
            .iter()
            .position(|r| r.command_id != cid)
            .map(|off| i + off)
            .unwrap_or(rows.len());

        let group = &rows[i..j];
        let labels = annotate(group);

        let mut steps: Vec<AnnotatedStep> = group
            .iter()
            .zip(labels.iter())
            .map(|(row, label)| AnnotatedStep {
                step_index: row.step_index,
                tool: row.tool.clone(),
                raw: row.raw.clone(),
                connector: row.connector.clone(),
                label: label.clone(),
            })
            .collect();

        // Second pass: ResponseSink detection.
        // Clean file-writing step following a CredentialUse via `|`, stopping if a
        // Discard tool (e.g. `wc -l`, `sha256sum`) reduces the response to metadata.
        {
            let mut credential_use_pipe_active = false;
            for step in &mut steps {
                if step.label == TaintLabel::CredentialUse && step.connector == "|" {
                    credential_use_pipe_active = true;
                } else if credential_use_pipe_active {
                    if tool_behavior(&step.tool) == TaintBehavior::Discard {
                        credential_use_pipe_active = false;
                        continue;
                    }
                    let writes_via_proc_sub = extract_output_proc_subs(&step.raw)
                        .into_iter()
                        .any(|sub| {
                            crate::parse::parse_pipeline(sub)
                                .iter()
                                .any(|s| is_response_writer(&s.tool, &s.raw))
                        });
                    if step.label == TaintLabel::Clean
                        && (is_response_writer(&step.tool, &step.raw) || writes_via_proc_sub)
                    {
                        step.label = TaintLabel::ResponseSink;
                    }
                    if step.connector != "|" {
                        credential_use_pipe_active = false;
                    }
                } else {
                    credential_use_pipe_active = false;
                }
            }
        }

        if steps.iter().any(|s| s.label != TaintLabel::Clean) {
            pipelines.push(TaintedPipeline {
                command_text: group[0].command_text.clone(),
                timestamp_iso: group[0].timestamp_iso.clone(),
                steps,
            });
        }

        i = j;
    }
    pipelines
}
