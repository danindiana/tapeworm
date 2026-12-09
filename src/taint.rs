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
pub enum TaintLabel {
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
    pub fn is_warning(&self) -> bool {
        matches!(
            self,
            TaintLabel::NetworkSink
                | TaintLabel::FileSink
                | TaintLabel::ProcessSink
                | TaintLabel::ResponseSink
        )
    }

    pub fn as_str(&self) -> &'static str {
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
}

pub struct AnnotatedStep {
    pub step_index: i64,
    pub tool: String,
    pub raw: String,
    pub connector: String,
    pub label: TaintLabel,
}

pub struct TaintedPipeline {
    pub command_text: String,
    pub timestamp_iso: String,
    pub steps: Vec<AnnotatedStep>,
}

/// A raw row returned from the database query (one step per row, joined with command).
pub struct StepRow {
    pub command_id: i64,
    pub command_text: String,
    pub timestamp_iso: String,
    pub step_index: i64,
    pub tool: String,
    pub raw: String,
    pub connector: String,
}

/// Returns true if `raw` contains an unquoted shell output redirection (`>` or `>>`)
/// to a non-`/dev/null` file (ignoring fd duplications like `2>&1` or `>&2`).
fn has_file_redirect(raw: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = raw.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '\\' if !in_single => {
                chars.next();
            }
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '>' if !in_single && !in_double => {
                if chars.peek() == Some(&'>') {
                    chars.next();
                }
                if chars.peek() == Some(&'&') {
                    chars.next();
                    continue;
                }
                while matches!(chars.peek(), Some(' ' | '\t')) {
                    chars.next();
                }
                let mut target = String::new();
                while let Some(&next) = chars.peek() {
                    if next.is_ascii_whitespace() {
                        break;
                    }
                    target.push(next);
                    chars.next();
                }
                if !target.is_empty() && target != "/dev/null" {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Returns true if `raw` passes a tool-specific output-file flag.
fn has_output_flag(tool: &str, raw: &str) -> bool {
    let mut toks = raw.split_ascii_whitespace().peekable();
    // Skip argv[0]
    toks.next();
    while let Some(tok) = toks.next() {
        match tool {
            "curl" => {
                if tok == "-o" || tok == "--output" {
                    if let Some(arg) = toks.peek() {
                        if *arg != "-" && *arg != "/dev/null" {
                            return true;
                        }
                    }
                } else if tok == "-O" || tok == "--remote-name" {
                    return true;
                } else if let Some(val) = tok.strip_prefix("--output=") {
                    if !val.is_empty() && val != "-" && val != "/dev/null" {
                        return true;
                    }
                }
            }
            "wget" => {
                if tok == "-O" || tok == "--output-document" {
                    if let Some(arg) = toks.peek() {
                        if *arg != "-" && *arg != "/dev/null" {
                            return true;
                        }
                    }
                } else if let Some(val) = tok.strip_prefix("--output-document=") {
                    if !val.is_empty() && val != "-" && val != "/dev/null" {
                        return true;
                    }
                }
            }
            "openssl" => {
                if tok == "-out" {
                    if let Some(arg) = toks.peek() {
                        if *arg != "-" && *arg != "/dev/null" {
                            return true;
                        }
                    }
                }
            }
            "gpg" | "gpg2" => {
                if tok == "-o" || tok == "--output" {
                    if let Some(arg) = toks.peek() {
                        if *arg != "-" && *arg != "/dev/null" {
                            return true;
                        }
                    }
                } else if let Some(val) = tok.strip_prefix("--output=") {
                    if !val.is_empty() && val != "-" && val != "/dev/null" {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Returns true if `tee` has at least one non-`/dev/null` file argument.
fn tee_writes_file(raw: &str) -> bool {
    raw.split_ascii_whitespace()
        .skip(1)
        .any(|tok| !tok.starts_with('-') && tok != "/dev/null")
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

/// Annotate a sequence of pipeline steps (for one command, ordered by step_index).
fn annotate(steps: &[StepRow]) -> Vec<TaintLabel> {
    let mut labels = Vec::with_capacity(steps.len());
    let mut stdin_tainted = false;

    for step in steps {
        let has_redacted = step.raw.contains("<REDACTED>");
        let behavior = tool_behavior(&step.tool);

        let label = if has_redacted {
            match behavior {
                TaintBehavior::NetworkSink
                | TaintBehavior::FileSink
                | TaintBehavior::ProcessSink => TaintLabel::CredentialUse,
                _ => TaintLabel::TaintSource,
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

        // `tee` writes to disk (FileSink) AND mirrors stdin to stdout, so taint keeps flowing.
        let stdout_tainted = matches!(label, TaintLabel::TaintSource | TaintLabel::Propagated)
            || (label == TaintLabel::FileSink && step.tool == "tee");
        stdin_tainted = stdout_tainted && step.connector == "|";

        labels.push(label);
    }

    labels
}

/// Group raw DB rows by command_id, run `annotate()` on each group, and return
/// only pipelines that have at least one non-Clean step.
pub fn build_tainted_pipelines(rows: Vec<StepRow>) -> Vec<TaintedPipeline> {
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
                    if step.label == TaintLabel::Clean && is_response_writer(&step.tool, &step.raw)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn make_steps(specs: &[(&str, &str, &str)]) -> Vec<StepRow> {
        specs
            .iter()
            .enumerate()
            .map(|(i, (tool, raw, connector))| StepRow {
                command_id: 1,
                command_text: String::new(),
                timestamp_iso: String::new(),
                step_index: i as i64,
                tool: tool.to_string(),
                raw: raw.to_string(),
                connector: connector.to_string(),
            })
            .collect()
    }

    fn labels(specs: &[(&str, &str, &str)]) -> Vec<TaintLabel> {
        annotate(&make_steps(specs))
    }

    fn full_labels(specs: &[(&str, &str, &str)]) -> Vec<TaintLabel> {
        let rows = make_steps(specs);
        let pipelines = build_tainted_pipelines(rows);
        if pipelines.is_empty() {
            return vec![TaintLabel::Clean; specs.len()];
        }
        pipelines
            .into_iter()
            .next()
            .unwrap()
            .steps
            .into_iter()
            .map(|s| s.label)
            .collect()
    }

    #[test]
    fn curl_credential_does_not_propagate() {
        let ls = labels(&[
            (
                "curl",
                "curl --token <REDACTED> https://api.example.com",
                "|",
            ),
            ("jq", "jq .", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::CredentialUse);
        assert_eq!(ls[1], TaintLabel::Clean);
        assert!(!ls[0].is_warning());
    }

    #[test]
    fn mysql_credential_does_not_propagate() {
        let ls = labels(&[
            ("mysql", "mysql -p <REDACTED> -e 'SELECT 1'", "|"),
            ("grep", "grep 1", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::CredentialUse);
        assert_eq!(ls[1], TaintLabel::Clean);
    }

    #[test]
    fn echo_secret_propagates() {
        let ls = labels(&[
            ("echo", "echo <REDACTED>", "|"),
            ("base64", "base64", "|"),
            ("curl", "curl -d @- http://host", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::TaintSource);
        assert_eq!(ls[1], TaintLabel::Propagated);
        assert_eq!(ls[2], TaintLabel::NetworkSink);
        assert!(ls[2].is_warning());
    }

    #[test]
    fn grep_secret_pattern_propagates() {
        let ls = labels(&[
            ("grep", "grep <REDACTED> logfile", "|"),
            ("head", "head", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::TaintSource);
        assert_eq!(ls[1], TaintLabel::Propagated);
    }

    #[test]
    fn wc_discards_taint() {
        let ls = labels(&[
            ("echo", "echo <REDACTED>", "|"),
            ("wc", "wc -c", "|"),
            ("grep", "grep .", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::TaintSource);
        assert_eq!(ls[1], TaintLabel::Discarded);
        assert_eq!(ls[2], TaintLabel::Clean);
    }

    #[test]
    fn and_connector_does_not_propagate() {
        let ls = labels(&[
            ("echo", "echo <REDACTED>", "&&"),
            ("cat", "cat /etc/passwd", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::TaintSource);
        assert_eq!(ls[1], TaintLabel::Clean);
    }

    #[test]
    fn semicolon_does_not_propagate() {
        let ls = labels(&[("echo", "echo <REDACTED>", ";"), ("ls", "ls", "")]);
        assert_eq!(ls[0], TaintLabel::TaintSource);
        assert_eq!(ls[1], TaintLabel::Clean);
    }

    #[test]
    fn multi_hop_propagation() {
        let ls = labels(&[
            ("echo", "echo <REDACTED>", "|"),
            ("sed", "sed s/x/y/", "|"),
            ("awk", "awk '{print}'", "|"),
            ("curl", "curl -d @- http://host", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::TaintSource);
        assert_eq!(ls[1], TaintLabel::Propagated);
        assert_eq!(ls[2], TaintLabel::Propagated);
        assert_eq!(ls[3], TaintLabel::NetworkSink);
    }

    #[test]
    fn tee_is_file_sink_and_still_propagates_downstream() {
        let ls = labels(&[
            ("echo", "echo <REDACTED>", "|"),
            ("tee", "tee /tmp/out.txt", "|"),
            ("grep", "grep .", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::TaintSource);
        assert_eq!(ls[1], TaintLabel::FileSink);
        assert!(ls[1].is_warning());
        assert_eq!(ls[2], TaintLabel::Propagated);
    }

    #[test]
    fn openssl_out_and_gpg_o_are_file_sinks() {
        let ls1 = labels(&[
            ("echo", "echo <REDACTED>", "|"),
            ("openssl", "openssl enc -aes-256-cbc -out /tmp/s.enc", ""),
        ]);
        assert_eq!(ls1[1], TaintLabel::FileSink);

        let ls2 = labels(&[
            ("echo", "echo <REDACTED>", "|"),
            ("gpg", "gpg -c -o /tmp/s.gpg", ""),
        ]);
        assert_eq!(ls2[1], TaintLabel::FileSink);
    }

    #[test]
    fn redirect_from_tainted_stdin_is_file_sink() {
        let ls = labels(&[
            ("echo", "echo <REDACTED>", "|"),
            ("cat", "cat > /tmp/leak.txt", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::TaintSource);
        assert_eq!(ls[1], TaintLabel::FileSink);
    }

    #[test]
    fn dev_null_redirect_is_not_file_sink() {
        let ls = labels(&[
            ("echo", "echo <REDACTED>", "|"),
            ("grep", "grep foo >/dev/null 2>&1", ""),
        ]);
        assert_eq!(ls[1], TaintLabel::Propagated);
    }

    #[test]
    fn tee_after_credential_use_is_response_sink() {
        let ls = full_labels(&[
            (
                "curl",
                "curl --token <REDACTED> https://api.example.com",
                "|",
            ),
            ("jq", "jq .result", "|"),
            ("tee", "tee /tmp/out.json", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::CredentialUse);
        assert_eq!(ls[1], TaintLabel::Clean);
        assert_eq!(ls[2], TaintLabel::ResponseSink);
        assert!(ls[2].is_warning());
    }

    #[test]
    fn redirect_after_credential_use_is_response_sink() {
        let ls = full_labels(&[
            (
                "curl",
                "curl --token <REDACTED> https://api.example.com",
                "|",
            ),
            ("jq", "jq .result > /tmp/out.json", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::CredentialUse);
        assert_eq!(ls[1], TaintLabel::ResponseSink);
    }

    #[test]
    fn discard_breaks_response_sink_chain() {
        let ls = full_labels(&[
            (
                "curl",
                "curl --token <REDACTED> https://api.example.com",
                "|",
            ),
            ("wc", "wc -l", "|"),
            ("tee", "tee /tmp/count.txt", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::CredentialUse);
        assert_eq!(ls[1], TaintLabel::Clean);
        assert_eq!(ls[2], TaintLabel::Clean);
    }

    #[test]
    fn direct_tee_after_credential_use() {
        let ls = full_labels(&[
            (
                "curl",
                "curl --token <REDACTED> https://api.example.com",
                "|",
            ),
            ("tee", "tee /tmp/out.json", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::CredentialUse);
        assert_eq!(ls[1], TaintLabel::ResponseSink);
    }

    #[test]
    fn and_separated_file_write_is_not_response_sink() {
        let ls = full_labels(&[
            ("curl", "curl --token <REDACTED> https://api", "&&"),
            ("cp", "cp /tmp/existing /tmp/copy", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::CredentialUse);
        assert_eq!(ls[1], TaintLabel::Clean);
    }

    #[test]
    fn wget_output_flag_is_response_sink() {
        let ls = full_labels(&[("wget", "wget --password <REDACTED> -O /tmp/data.xml", "")]);
        assert_eq!(ls[0], TaintLabel::CredentialUse);
    }

    #[test]
    fn dd_after_credential_use_is_response_sink() {
        let ls = full_labels(&[
            ("curl", "curl --token <REDACTED> https://api/binary", "|"),
            ("dd", "dd of=/tmp/dump.bin", ""),
        ]);
        assert_eq!(ls[0], TaintLabel::CredentialUse);
        assert_eq!(ls[1], TaintLabel::ResponseSink);
    }

    #[test]
    fn clean_pipeline() {
        let ls = labels(&[
            ("grep", "grep foo bar.txt", "|"),
            ("sort", "sort", "|"),
            ("uniq", "uniq -c", ""),
        ]);
        assert!(ls.iter().all(|l| *l == TaintLabel::Clean));
    }
}
