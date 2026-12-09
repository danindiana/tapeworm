//! Pipeline step parser and tool name extraction.

/// A single step within a pipeline (one side of a `|`, `|&`, `&&`, `||`, or `;`).
#[derive(Debug, Clone)]
pub struct PipelineStep {
    pub index: usize,
    /// The extracted tool name (argv[0], basename, wrappers stripped).
    pub tool: String,
    /// The raw text of this step, trimmed.
    pub raw: String,
    /// The operator that follows this step: `|`, `&&`, `||`, `;`, or `""` for the last step.
    pub connector: String,
}

/// Split a shell command string into pipeline steps.
///
/// Splits on `|`, `|&`, `&&`, `||`, `;` at the top level only — respects single quotes,
/// double quotes, backslash escapes, backticks, `(` `)` subshell groupings, and `$(...)` expansions.
pub fn parse_pipeline(cmd: &str) -> Vec<PipelineStep> {
    let mut steps: Vec<(String, String)> = Vec::new(); // (raw, connector)
    let mut current = String::new();
    let mut chars = cmd.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    // Saved (in_single, in_double) quote state for each open `(` or `$(` nesting level.
    let mut paren_stack: Vec<(bool, bool)> = Vec::new();

    while let Some(c) = chars.next() {
        let top_level = !in_single && !in_double && !in_backtick && paren_stack.is_empty();
        match c {
            // --- Quote handling ---
            '\'' if !in_double && !in_backtick => {
                in_single = !in_single;
                current.push(c);
            }
            '"' if !in_single && !in_backtick => {
                in_double = !in_double;
                current.push(c);
            }

            // --- Backslash escape (not in single quotes) ---
            '\\' if !in_single => {
                current.push(c);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }

            // --- Backtick command substitution (not in single quotes) ---
            '`' if !in_single => {
                in_backtick = !in_backtick;
                current.push(c);
            }

            // --- $( subshell: push quote context and start fresh inside subshell ---
            '$' if !in_single && !in_backtick => {
                current.push(c);
                if chars.peek() == Some(&'(') {
                    current.push(chars.next().unwrap());
                    paren_stack.push((in_single, in_double));
                    in_single = false;
                    in_double = false;
                }
            }

            // --- Bare ( increments depth when not in any quote ---
            '(' if !in_single && !in_double && !in_backtick => {
                paren_stack.push((in_single, in_double));
                current.push(c);
            }

            // --- ) closes the current subshell/group when outside quotes inside it ---
            ')' if !in_single && !in_double && !in_backtick => {
                if let Some((prev_s, prev_d)) = paren_stack.pop() {
                    in_single = prev_s;
                    in_double = prev_d;
                }
                current.push(c);
            }

            // --- Operators — only split at top level ---
            '|' if top_level => {
                if chars.peek() == Some(&'|') {
                    chars.next();
                    flush(&mut steps, &current, "||");
                } else {
                    if chars.peek() == Some(&'&') {
                        // bash/zsh `|&` (pipe stdout+stderr) — record as `|`
                        chars.next();
                    }
                    flush(&mut steps, &current, "|");
                }
                current.clear();
            }

            '&' if top_level => {
                if chars.peek() == Some(&'&') {
                    chars.next();
                    flush(&mut steps, &current, "&&");
                    current.clear();
                } else {
                    // Bare & (background job or &>) — keep as part of step text
                    current.push(c);
                }
            }

            ';' if top_level => {
                flush(&mut steps, &current, ";");
                current.clear();
            }

            _ => current.push(c),
        }
    }

    // Remaining text is the last step (connector = "")
    let raw = current.trim().to_string();
    if !raw.is_empty() {
        steps.push((raw, String::new()));
    }

    steps
        .into_iter()
        .enumerate()
        .map(|(i, (raw, connector))| {
            let tool = extract_tool(&raw);
            PipelineStep { index: i, tool, raw, connector }
        })
        .collect()
}

fn flush(steps: &mut Vec<(String, String)>, current: &str, connector: &str) {
    let raw = current.trim().to_string();
    if !raw.is_empty() {
        steps.push((raw, connector.to_string()));
    }
}

/// Specification for a wrapper command: how many positional arguments it consumes
/// before the wrapped command, and which flags consume the following token as an argument.
struct WrapperSpec {
    name: &'static str,
    positional_args: usize,
    arg_flags: &'static [&'static str],
}

const WRAPPER_SPECS: &[WrapperSpec] = &[
    WrapperSpec {
        name: "sudo",
        positional_args: 0,
        arg_flags: &[
            "-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt",
            "-r", "--role", "-t", "--type", "-C", "--close-from",
            "-T", "--command-timeout", "-U", "--other-user", "-D", "--chdir", "-R", "--chroot",
        ],
    },
    WrapperSpec {
        name: "env",
        positional_args: 0,
        arg_flags: &["-u", "--unset", "-C", "--chdir", "-S", "--split-string"],
    },
    WrapperSpec {
        name: "doas",
        positional_args: 0,
        arg_flags: &["-u", "-C"],
    },
    WrapperSpec {
        name: "nice",
        positional_args: 0,
        arg_flags: &["-n", "--adjustment"],
    },
    WrapperSpec {
        name: "ionice",
        positional_args: 0,
        arg_flags: &["-c", "--class", "-n", "--classdata", "-p", "-P", "-u"],
    },
    WrapperSpec {
        name: "chrt",
        positional_args: 1, // chrt [flags] PRIORITY CMD
        arg_flags: &["-p", "--pid"],
    },
    WrapperSpec {
        name: "stdbuf",
        positional_args: 0,
        arg_flags: &["-i", "--input", "-o", "--output", "-e", "--error"],
    },
    WrapperSpec {
        name: "nohup",
        positional_args: 0,
        arg_flags: &[],
    },
    WrapperSpec {
        name: "time",
        positional_args: 0,
        arg_flags: &["-f", "--format", "-o", "--output"],
    },
    WrapperSpec {
        name: "watch",
        positional_args: 0,
        arg_flags: &["-n", "--interval"],
    },
    WrapperSpec {
        name: "timeout",
        positional_args: 1, // timeout [flags] DURATION CMD
        arg_flags: &["-k", "--kill-after", "-s", "--signal"],
    },
    WrapperSpec {
        name: "command",
        positional_args: 0,
        arg_flags: &[],
    },
    WrapperSpec {
        name: "builtin",
        positional_args: 0,
        arg_flags: &[],
    },
];

fn find_wrapper(tok: &str) -> Option<&'static WrapperSpec> {
    WRAPPER_SPECS.iter().find(|w| w.name == tok)
}

/// Extract the tool name from a pipeline step string.
///
/// Strips leading env-var assignments (`FOO=bar`), known wrapper commands,
/// wrapper flags (both boolean and argument-taking), positional wrapper arguments
/// (like `timeout 30` or `chrt -f 99`), leading subshell parens, and path prefixes.
pub fn extract_tool(step: &str) -> String {
    let mut active_wrapper: Option<&'static WrapperSpec> = None;
    let mut remaining_positional: usize = 0;
    let mut skip_flag_arg = false;

    for raw_tok in step.split_ascii_whitespace() {
        let tok = raw_tok.trim_start_matches('(');
        if tok.is_empty() {
            continue;
        }

        if skip_flag_arg {
            skip_flag_arg = false;
            continue;
        }

        // Handle flags belonging to the active wrapper (before its positional args)
        if let Some(wrapper) = active_wrapper {
            if tok == "--" {
                // End of wrapper options — next non-positional token is the command
                active_wrapper = None;
                continue;
            }
            if tok.starts_with('-') {
                // Flags containing `=` carry their value inline (e.g. `--signal=KILL`)
                if !tok.contains('=') && wrapper.arg_flags.contains(&tok) {
                    skip_flag_arg = true;
                }
                continue;
            }
        }

        // Consume wrapper positional args (e.g., DURATION in `timeout -k 5 30 curl`)
        if remaining_positional > 0 {
            remaining_positional -= 1;
            if remaining_positional == 0 {
                active_wrapper = None;
            }
            continue;
        }

        // Skip env-var assignments: FOO=bar, _VAR=x, etc.
        if looks_like_assignment(tok) {
            continue;
        }

        // Chained or initial wrapper detection (strip path prefix so `/usr/bin/sudo` matches)
        let basename = tok.rsplit('/').next().unwrap_or(tok);
        if let Some(spec) = find_wrapper(basename) {
            active_wrapper = Some(spec);
            remaining_positional = spec.positional_args;
            continue;
        }

        return basename.to_string();
    }
    String::new()
}

/// Returns true if `tok` looks like a shell env-var assignment: `NAME=value`.
/// The name part must be non-empty and consist only of alphanumerics and `_`.
fn looks_like_assignment(tok: &str) -> bool {
    if let Some(eq_pos) = tok.find('=') {
        eq_pos > 0 && tok[..eq_pos].chars().all(|c| c.is_alphanumeric() || c == '_')
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tools(cmd: &str) -> Vec<String> {
        parse_pipeline(cmd).into_iter().map(|s| s.tool).collect()
    }

    fn connectors(cmd: &str) -> Vec<String> {
        parse_pipeline(cmd).into_iter().map(|s| s.connector).collect()
    }

    #[test]
    fn simple_pipe() {
        assert_eq!(tools("grep foo bar.txt | sort | uniq -c"), vec!["grep", "sort", "uniq"]);
        assert_eq!(connectors("grep foo | sort"), vec!["|", ""]);
    }

    #[test]
    fn pipe_stderr_operator() {
        assert_eq!(tools("cargo test |& grep FAILED"), vec!["cargo", "grep"]);
        assert_eq!(connectors("cargo test |& grep FAILED"), vec!["|", ""]);
    }

    #[test]
    fn and_chain() {
        assert_eq!(tools("make && make install"), vec!["make", "make"]);
        assert_eq!(connectors("make && make install"), vec!["&&", ""]);
    }

    #[test]
    fn or_chain() {
        assert_eq!(tools("git pull || echo failed"), vec!["git", "echo"]);
        assert_eq!(connectors("git pull || echo failed"), vec!["||", ""]);
    }

    #[test]
    fn semicolon_sequence() {
        assert_eq!(tools("cd /tmp; ls -la"), vec!["cd", "ls"]);
    }

    #[test]
    fn single_command() {
        let steps = parse_pipeline("ls -la");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].tool, "ls");
        assert_eq!(steps[0].connector, "");
    }

    #[test]
    fn quoted_pipe_not_split() {
        let steps = parse_pipeline("echo 'hello | world'");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].tool, "echo");
    }

    #[test]
    fn subshell_pipe_not_split() {
        let steps = parse_pipeline("echo \"$(date | tr ' ' '_')\"");
        assert_eq!(steps.len(), 1);
    }

    #[test]
    fn subshell_with_quoted_close_paren_not_split() {
        let steps = parse_pipeline("echo \"$(grep ')' file | wc)\"");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].tool, "echo");
    }

    #[test]
    fn backtick_pipe_not_split() {
        let steps = parse_pipeline("echo `ls | wc -l`");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].tool, "echo");
    }

    #[test]
    fn grouped_subshell() {
        let steps = parse_pipeline("(cd /tmp && ls) | grep foo");
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].tool, "cd");
        assert_eq!(steps[0].connector, "|");
        assert_eq!(steps[1].tool, "grep");
    }

    #[test]
    fn wrapper_stripping() {
        assert_eq!(tools("sudo apt install vim"), vec!["apt"]);
        assert_eq!(tools("sudo -u root rsync -av /src /dst"), vec!["rsync"]);
        assert_eq!(tools("sudo --user root rsync -av /src /dst"), vec!["rsync"]);
        assert_eq!(tools("sudo -E cargo build"), vec!["cargo"]);
        assert_eq!(tools("sudo -- ls -la"), vec!["ls"]);
        assert_eq!(tools("FOO=bar BAZ=qux grep pattern file"), vec!["grep"]);
        assert_eq!(tools("env -i PATH=/usr/local/bin cargo build"), vec!["cargo"]);
        assert_eq!(tools("time -p nice -n 10 make -j4"), vec!["make"]);
    }

    #[test]
    fn wrapper_stripping_extended() {
        assert_eq!(tools("stdbuf -oL grep foo /var/log/syslog"), vec!["grep"]);
        assert_eq!(tools("stdbuf -o L grep foo /var/log/syslog"), vec!["grep"]);
        assert_eq!(tools("timeout 30 curl https://example.com"), vec!["curl"]);
        assert_eq!(tools("timeout -k 5 30 curl https://example.com"), vec!["curl"]);
        assert_eq!(tools("timeout --signal=KILL 30 curl https://example.com"), vec!["curl"]);
        assert_eq!(tools("ionice -c 3 rsync -a /src/ /dst/"), vec!["rsync"]);
        assert_eq!(tools("doas apt upgrade"), vec!["apt"]);
        assert_eq!(tools("chrt -f 99 dd if=/dev/zero of=/dev/null"), vec!["dd"]);
        assert_eq!(tools("nohup python3 train.py &"), vec!["python3"]);
        assert_eq!(tools("sudo timeout 60 rsync -avz /src /dst"), vec!["rsync"]);
    }

    #[test]
    fn path_stripping() {
        assert_eq!(tools("/usr/bin/grep -r foo ."), vec!["grep"]);
        assert_eq!(tools("./target/release/tapeworm log"), vec!["tapeworm"]);
    }

    #[test]
    fn empty_input() {
        assert_eq!(parse_pipeline("").len(), 0);
        assert_eq!(parse_pipeline("   ").len(), 0);
    }

    #[test]
    fn double_pipe_is_or() {
        let steps = parse_pipeline("cmd1 || cmd2");
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0].connector, "||");
    }

    #[test]
    fn extract_tool_empty() {
        assert_eq!(extract_tool("   "), "");
        assert_eq!(extract_tool("FOO=bar BAR=baz"), "");
    }
}
