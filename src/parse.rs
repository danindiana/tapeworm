//! Pipeline step parser and tool name extraction.

/// A single step within a pipeline (one side of a `|`, `|&`, `&&`, `||`, `;`, or `&`).
#[derive(Debug, Clone)]
pub(crate) struct PipelineStep {
    pub(crate) index: usize,
    /// The extracted tool name (argv[0], basename, wrappers and shell keywords stripped).
    pub(crate) tool: String,
    /// The raw text of this step, trimmed.
    pub(crate) raw: String,
    /// The operator that follows this step: `|`, `&&`, `||`, `;`, `&`, or `""` for the last step.
    pub(crate) connector: String,
}

/// Split a shell command string into pipeline steps.
///
/// Splits on `|`, `|&`, `&&`, `||`, `;`, unquoted newlines, and bare `&` (background job,
/// not `&>` / `>&`) at the top level only — respects single quotes, double quotes,
/// backslash escapes, backticks, `(` `)` subshell groupings, and `$(...)` expansions.
pub(crate) fn parse_pipeline(cmd: &str) -> Vec<PipelineStep> {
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
                } else if chars.peek() == Some(&'>')
                    || current.ends_with('>')
                    || current.ends_with('<')
                {
                    // Redirection syntax (`&>`, `>&2`, `2>&1`, `<&0`) — part of step text
                    current.push(c);
                } else {
                    // Bare `&` background job separator (`sleep 1 & sleep 2` or `cmd &`)
                    flush(&mut steps, &current, "&");
                    current.clear();
                }
            }

            ';' | '\n' | '\r' if top_level => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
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
    } else if let Some((_, last_conn)) = steps.last_mut() {
        // Trailing `&` or `;` at end of command line has no following step
        if last_conn == "&" || last_conn == ";" {
            last_conn.clear();
        }
    }

    steps
        .into_iter()
        .enumerate()
        .map(|(i, (raw, connector))| {
            let tool = extract_tool(&raw);
            PipelineStep {
                index: i,
                tool,
                raw,
                connector,
            }
        })
        .collect()
}

fn flush(steps: &mut Vec<(String, String)>, current: &str, connector: &str) {
    let raw = current.trim().to_string();
    if !raw.is_empty() {
        steps.push((raw, connector.to_string()));
    }
}

/// Shell syntax headers whose entire clause is grammar rather than a command invocation
/// (e.g. `for i in 1 2 3`, `case $x in`, `select f in *`, `function foo`).
const NON_COMMAND_HEADERS: &[&str] = &["for", "select", "case", "function"];

/// Shell grammar keywords/tokens that prefix a command or stand alone as block delimiters
/// (`if cmd`, `while cmd`, `do cmd`, `then cmd`, `else cmd`, `done`, `fi`, `esac`, `{`, `}`, `!`).
const SKIP_KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "while", "until", "do", "done", "esac", "in", "coproc",
    "{", "}", "!",
];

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
            "-u",
            "--user",
            "-g",
            "--group",
            "-h",
            "--host",
            "-p",
            "--prompt",
            "-r",
            "--role",
            "-t",
            "--type",
            "-C",
            "--close-from",
            "-T",
            "--command-timeout",
            "-U",
            "--other-user",
            "-D",
            "--chdir",
            "-R",
            "--chroot",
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

fn is_invalid_tool_name(tok: &str) -> bool {
    tok.is_empty()
        || tok.contains("+=")
        || tok.chars().any(|c| {
            matches!(
                c,
                '(' | ')' | '{' | '}' | '$' | '"' | '\'' | '`' | '<' | '>' | ',' | ';' | '=' | '&'
            )
        })
}

/// Extract the tool name from a pipeline step string.
///
/// Strips shell grammar keywords (`for`, `while`, `do`, `done`, `then`, `fi`, …),
/// leading env-var assignments (`FOO=bar`), known wrapper commands and their
/// flags/positional args, leading subshell parens, and path prefixes.
/// Rejects shell function definitions (`foo(){`) and pasted code tokens containing
/// metacharacters (`(){}$"'`<>`, `+=`, `,`).
pub(crate) fn extract_tool(step: &str) -> String {
    let mut active_wrapper: Option<&'static WrapperSpec> = None;
    let mut remaining_positional: usize = 0;
    let mut skip_flag_arg = false;
    let mut seen_non_keyword = false;

    for raw_tok in step.split_ascii_whitespace() {
        // Function definition syntax (`foo()`, `foo(){`) — entire step is a definition header
        if !seen_non_keyword && (raw_tok.contains("()") || raw_tok.ends_with("){")) {
            return String::new();
        }
        // Only strip leading `(` for grouped subshells like `(cd /tmp && ls)`
        let tok = raw_tok.trim_start_matches('(');
        if tok.is_empty() {
            continue;
        }

        if skip_flag_arg {
            skip_flag_arg = false;
            continue;
        }

        // Before we've seen a wrapper or command, strip shell grammar keywords
        if !seen_non_keyword {
            if NON_COMMAND_HEADERS.contains(&tok) {
                return String::new();
            }
            if SKIP_KEYWORDS.contains(&tok) {
                continue;
            }
        }

        // Handle flags belonging to the active wrapper (before its positional args)
        if let Some(wrapper) = active_wrapper {
            if tok == "--" {
                active_wrapper = None;
                continue;
            }
            if tok.starts_with('-') {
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

        seen_non_keyword = true;

        // Strip trailing `)` only if raw_tok started with `(` (single-word subshell `(ls)`).
        // Also strip leading backslash alias-bypass (`\mysql`) and matching outer quotes (`"mysql"`).
        let unclosed_subshell = if raw_tok.starts_with('(') {
            tok.trim_end_matches(')')
        } else {
            tok
        };
        let unescaped = unclosed_subshell.trim_start_matches('\\');
        let cleaned = if unescaped.len() >= 2
            && ((unescaped.starts_with('"') && unescaped.ends_with('"'))
                || (unescaped.starts_with('\'') && unescaped.ends_with('\'')))
        {
            &unescaped[1..unescaped.len() - 1]
        } else {
            unescaped
        };

        // Reject pasted code / array assignments / metacharacter junk (N6)
        if is_invalid_tool_name(cleaned) {
            return String::new();
        }

        // Chained or initial wrapper detection (strip path prefix so `/usr/bin/sudo` matches)
        let basename = cleaned.rsplit('/').next().unwrap_or(cleaned);
        if is_invalid_tool_name(basename) {
            return String::new();
        }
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
        eq_pos > 0
            && tok[..eq_pos]
                .chars()
                .all(|c| c.is_alphanumeric() || c == '_')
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

    fn non_empty_tools(cmd: &str) -> Vec<String> {
        parse_pipeline(cmd)
            .into_iter()
            .map(|s| s.tool)
            .filter(|t| !t.is_empty())
            .collect()
    }

    fn connectors(cmd: &str) -> Vec<String> {
        parse_pipeline(cmd)
            .into_iter()
            .map(|s| s.connector)
            .collect()
    }

    #[test]
    fn simple_pipe() {
        assert_eq!(
            tools("grep foo bar.txt | sort | uniq -c"),
            vec!["grep", "sort", "uniq"]
        );
        assert_eq!(connectors("grep foo | sort"), vec!["|", ""]);
    }

    #[test]
    fn pipe_stderr_operator() {
        assert_eq!(tools("cargo test |& grep FAILED"), vec!["cargo", "grep"]);
        assert_eq!(connectors("cargo test |& grep FAILED"), vec!["|", ""]);
    }

    #[test]
    fn background_job_split_preserves_redirects() {
        assert_eq!(tools("sleep 1 & sleep 2"), vec!["sleep", "sleep"]);
        assert_eq!(connectors("sleep 1 & sleep 2"), vec!["&", ""]);
        // Redirections with `&` must NOT split
        assert_eq!(tools("cmd &> /dev/null"), vec!["cmd"]);
        assert_eq!(tools("cmd 2>&1 | grep err"), vec!["cmd", "grep"]);
        // Trailing `&` produces a single step with empty connector
        let steps = parse_pipeline("nohup python3 train.py &");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].tool, "python3");
        assert_eq!(steps[0].connector, "");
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
    fn shell_keywords_are_not_recorded_as_tools() {
        assert_eq!(
            non_empty_tools("for i in 1 2 3; do echo $i; done"),
            vec!["echo"]
        );
        assert_eq!(
            non_empty_tools("while read line; do grep foo; done"),
            vec!["read", "grep"]
        );
        assert_eq!(
            non_empty_tools("if grep -q foo bar; then echo ok; else echo fail; fi"),
            vec!["grep", "echo", "echo"]
        );
        assert_eq!(non_empty_tools("! grep foo bar"), vec!["grep"]);
        assert_eq!(non_empty_tools("{ ls; pwd; }"), vec!["ls", "pwd"]);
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
        assert_eq!(
            tools("env -i PATH=/usr/local/bin cargo build"),
            vec!["cargo"]
        );
        assert_eq!(tools("time -p nice -n 10 make -j4"), vec!["make"]);
    }

    #[test]
    fn wrapper_stripping_extended() {
        assert_eq!(tools("stdbuf -oL grep foo /var/log/syslog"), vec!["grep"]);
        assert_eq!(tools("stdbuf -o L grep foo /var/log/syslog"), vec!["grep"]);
        assert_eq!(tools("timeout 30 curl https://example.com"), vec!["curl"]);
        assert_eq!(
            tools("timeout -k 5 30 curl https://example.com"),
            vec!["curl"]
        );
        assert_eq!(
            tools("timeout --signal=KILL 30 curl https://example.com"),
            vec!["curl"]
        );
        assert_eq!(tools("ionice -c 3 rsync -a /src/ /dst/"), vec!["rsync"]);
        assert_eq!(tools("doas apt upgrade"), vec!["apt"]);
        assert_eq!(tools("chrt -f 99 dd if=/dev/zero of=/dev/null"), vec!["dd"]);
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

    #[test]
    fn rejects_function_defs_and_pasted_code_metacharacters() {
        for junk in [
            "_mc_precmd(){ echo hi; }",
            "precmd_functions+=(_mc_precmd)",
            r#"print(f"- hello")"#,
            r#"print(f"Cost: {x}")"#,
            "j∈Sorted(Pi,l,:)",
        ] {
            assert_eq!(extract_tool(junk), "", "should reject junk tool: {junk}");
        }
        // Valid subshell grouping still works
        assert_eq!(extract_tool("(ls)"), "ls");
    }

    #[test]
    fn multiline_and_process_substitution_parsing() {
        // Unquoted newline separates commands like `;`
        assert_eq!(tools("echo hello\ncurl https://example.com"), vec!["echo", "curl"]);
        assert_eq!(connectors("echo hello\ncurl https://example.com"), vec![";", ""]);
        // Line continuation after pipe stays a single pipe connector
        assert_eq!(tools("echo hello |\ngrep hello"), vec!["echo", "grep"]);
        assert_eq!(connectors("echo hello |\ngrep hello"), vec!["|", ""]);
        // Escaped line continuation stays one step
        assert_eq!(tools("curl \\\n  --silent https://example.com"), vec!["curl"]);
        // Process substitution internal pipes are not split at top level
        assert_eq!(
            tools("diff <(sort a | uniq) <(sort b | uniq)"),
            vec!["diff"]
        );
        // Nested command substitutions stay one step
        assert_eq!(tools("echo $(printf '%s' $(date | tr ' ' '_'))"), vec!["echo"]);
        // Multibyte UTF-8 arguments
        assert_eq!(tools("echo 日本語 🚀 | grep 日本語"), vec!["echo", "grep"]);
    }
}
