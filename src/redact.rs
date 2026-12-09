//! Scrub credential-like values from shell commands before they are stored.
//!
//! The goal is best-effort: catch the most common patterns (passwords and tokens
//! passed as flag arguments) without false-positives on benign content. We never
//! block recording — a command that looks fully opaque after redaction is still
//! recorded, just with the sensitive token replaced by `<REDACTED>`.
//!
//! ## Coverage
//!
//! | Pattern                            | Example                            | Outcome                       |
//! |------------------------------------|-------------------------------------|-------------------------------|
//! | flag + space + value               | `mysql -p s3cr3t`                  | `mysql -p <REDACTED>`         |
//! | flag=value                         | `curl --token=abc`                 | `curl --token=<REDACTED>`     |
//! | concatenated short flag+value      | `mysql -ps3cr3t`                   | `mysql -p<REDACTED>`          |
//! | env-var assignment                 | `API_KEY=xyz ./deploy.sh`          | `API_KEY=<REDACTED> ./deploy.sh` |
//! | command-substitution value         | `curl --token $(cat /tmp/tok)`     | `curl --token <REDACTED>`     |
//! | subshell-in-flag                   | `mysql -p$(echo s3cr3t)`           | `mysql -p<REDACTED>`          |
//!
//! ## Known limitations
//!
//! - `-p` is overloaded: `ssh -p 22` loses its port value. We err toward redaction.
//!   Uppercase `-P` (e.g. `scp -P 2222`, `xargs -P 4`) is NOT redacted.
//! - Indirect references (`TOKEN=$(vault read …); curl --token $TOKEN`) are two
//!   separate commands; only the second can be caught if `$TOKEN` appears literally.
//! - Double-indirection (`eval …`, here-strings) is undecidable without actually
//!   executing the shell — we don't attempt it.
//!
//! ## Shell-side mitigation
//!
//! - Prefix with a space + set `HISTIGNORE=" *"` / `setopt HIST_IGNORE_SPACE`
//!   (tapeworm's shell hooks also skip leading-space commands).
//! - Use `read -rs SECRET` to avoid secrets appearing on the command line at all.

/// Long flags (matched case-insensitively) whose next token or `=value` is a secret.
const SECRET_LONG_FLAGS: &[&str] = &[
    "--password",
    "--passwd",
    "--pass",
    "--secret",
    "--secret-key",
    "--secret-access-key",
    "--token",
    "--api-key",
    "--apikey",
    "--auth",
    "--auth-token",
    "--bearer",
    "--private-key",
    "--signing-key",
    "--access-key",
    "--access-key-id",
    "--client-secret",
];

/// Short flags (matched case-sensitively) whose next token or concatenated suffix is a secret.
const SECRET_SHORT_FLAGS: &[&str] = &["-p"];

/// Substrings that, when found in the KEY part of a KEY=VALUE token, mark the
/// VALUE for redaction.
const SECRET_ENV_SUBSTRINGS: &[&str] = &[
    "PASSWORD", "PASSWD", "SECRET", "TOKEN", "API_KEY", "APIKEY",
    "AUTH", "BEARER", "PRIVATE_KEY", "ACCESS_KEY", "SIGNING_KEY",
    "CLIENT_SECRET",
];

fn is_secret_flag(s: &str) -> bool {
    if s.starts_with("--") {
        let lower = s.to_ascii_lowercase();
        SECRET_LONG_FLAGS.iter().any(|f| *f == lower)
    } else {
        SECRET_SHORT_FLAGS.contains(&s)
    }
}

fn is_2char_secret_flag(s: &str) -> bool {
    SECRET_SHORT_FLAGS.contains(&s)
}

#[derive(Debug, PartialEq)]
enum Segment {
    Word(String),
    Whitespace(String),
    Operator(String),
}

pub fn redact_command(cmd: &str) -> String {
    let segments = tokenize(cmd);
    let mut out = String::with_capacity(cmd.len());
    let mut redact_next = false;

    for seg in &segments {
        match seg {
            Segment::Whitespace(ws) => {
                if ws.contains('\n') || ws.contains('\r') {
                    redact_next = false;
                }
                out.push_str(ws);
            }
            Segment::Operator(op) => {
                redact_next = false;
                out.push_str(op);
            }
            Segment::Word(token) => {
                // ── The previous token was a credential flag: redact whatever this is ──
                if redact_next {
                    out.push_str("<REDACTED>");
                    redact_next = false;
                    continue;
                }

                // ── flag=value  (e.g. --token=abc, -p=s3cr3t, API_KEY=xyz) ──
                if let Some((flag, _value)) = token.split_once('=') {
                    if is_secret_flag(flag) {
                        out.push_str(flag);
                        out.push_str("=<REDACTED>");
                        continue;
                    }
                    // ── env-var assignment: API_KEY=xyz or export MY_TOKEN=abc ──
                    if !flag.starts_with('-') {
                        let key_upper = flag.to_ascii_uppercase();
                        if SECRET_ENV_SUBSTRINGS.iter().any(|s| key_upper.contains(s)) {
                            out.push_str(flag);
                            out.push_str("=<REDACTED>");
                            continue;
                        }
                    }
                }

                // ── Concatenated short flag+value: -ps3cr3t or -p$(echo x) ──
                // UTF-8 safe and case-sensitive (-p matches, -P does not).
                if token.starts_with('-') && !token.starts_with("--") {
                    let mut chars = token.chars();
                    if let (Some('-'), Some(flag_ch), Some(_)) =
                        (chars.next(), chars.next(), chars.next())
                    {
                        let candidate = format!("-{flag_ch}");
                        if is_2char_secret_flag(&candidate) {
                            out.push_str(&candidate);
                            out.push_str("<REDACTED>");
                            continue;
                        }
                    }
                }

                // ── Standalone flag: next token is the value ──
                if is_secret_flag(token) {
                    out.push_str(token);
                    redact_next = true;
                    continue;
                }

                out.push_str(token);
            }
        }
    }

    out
}

/// Tokenize a shell command into words, whitespace, and top-level control operators,
/// preserving exact original spacing and newlines.
///
/// - Quoted spans (single or double) are kept together.
/// - Backslash escapes are respected outside single quotes (in POSIX, backslashes
///   inside single quotes are literal).
/// - `$(...)` subshells and `` `...` `` backtick spans are kept atomic.
fn tokenize(s: &str) -> Vec<Segment> {
    let mut segments: Vec<Segment> = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut subshell_depth: usize = 0;
    let mut chars = s.chars().peekable();

    let flush_word = |segments: &mut Vec<Segment>, current: &mut String| {
        if !current.is_empty() {
            segments.push(Segment::Word(std::mem::take(current)));
        }
    };

    while let Some(ch) = chars.next() {
        let top_level = !in_single && !in_double && !in_backtick && subshell_depth == 0;
        match ch {
            // ── Backslash escape — NOT active inside single quotes (POSIX) ──
            '\\' if !in_single => {
                current.push(ch);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            // ── Single-quote toggle ──
            '\'' if !in_double && !in_backtick => {
                in_single = !in_single;
                current.push(ch);
            }
            // ── Double-quote toggle ──
            '"' if !in_single => {
                in_double = !in_double;
                current.push(ch);
            }
            // ── Backtick: toggle legacy command substitution span ──
            '`' if !in_single => {
                in_backtick = !in_backtick;
                current.push(ch);
            }
            // ── Dollar-paren: start of $(...) subshell ──
            '$' if !in_single => {
                current.push(ch);
                if chars.peek() == Some(&'(') {
                    subshell_depth += 1;
                    current.push(chars.next().unwrap());
                }
            }
            // ── Open paren outside quotes: bare subshell grouping (…) ──
            '(' if !in_single && !in_double => {
                subshell_depth += 1;
                current.push(ch);
            }
            // ── Close paren: exit subshell depth ──
            ')' if !in_single && subshell_depth > 0 => {
                subshell_depth -= 1;
                current.push(ch);
            }
            // ── Whitespace at top level (including newlines) ──
            ' ' | '\t' | '\n' | '\r' if top_level => {
                flush_word(&mut segments, &mut current);
                let mut ws = String::new();
                ws.push(ch);
                while matches!(chars.peek(), Some(' ' | '\t' | '\n' | '\r')) {
                    ws.push(chars.next().unwrap());
                }
                segments.push(Segment::Whitespace(ws));
            }
            // ── Top-level shell operators break `redact_next` ──
            ';' if top_level => {
                flush_word(&mut segments, &mut current);
                segments.push(Segment::Operator(";".to_string()));
            }
            '|' if top_level => {
                flush_word(&mut segments, &mut current);
                if chars.peek() == Some(&'|') {
                    chars.next();
                    segments.push(Segment::Operator("||".to_string()));
                } else {
                    segments.push(Segment::Operator("|".to_string()));
                }
            }
            '&' if top_level && chars.peek() == Some(&'&') => {
                flush_word(&mut segments, &mut current);
                chars.next();
                segments.push(Segment::Operator("&&".to_string()));
            }
            _ => current.push(ch),
        }
    }
    flush_word(&mut segments, &mut current);
    segments
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Basic flag patterns ──────────────────────────────────────────────────

    #[test]
    fn flag_space_value() {
        assert_eq!(
            redact_command("mysql -u root -p s3cr3t -h localhost"),
            "mysql -u root -p <REDACTED> -h localhost"
        );
    }

    #[test]
    fn flag_equals_value() {
        assert_eq!(
            redact_command("curl --token=abc123 https://api.example.com"),
            "curl --token=<REDACTED> https://api.example.com"
        );
    }

    #[test]
    fn env_var_assignment() {
        assert_eq!(
            redact_command("API_KEY=supersecret ./deploy.sh"),
            "API_KEY=<REDACTED> ./deploy.sh"
        );
    }

    #[test]
    fn export_assignment() {
        assert_eq!(
            redact_command("export AWS_SECRET_ACCESS_KEY=AKIA1234"),
            "export AWS_SECRET_ACCESS_KEY=<REDACTED>"
        );
    }

    #[test]
    fn benign_commands_unchanged() {
        let cmd = "cargo build --release";
        assert_eq!(redact_command(cmd), cmd);
    }

    #[test]
    fn preserves_whitespace_and_newlines() {
        let cmd = "echo   hello\tworld\nls -la";
        assert_eq!(redact_command(cmd), cmd);
    }

    #[test]
    fn multiline_env_assignment_only_redacts_value() {
        let cmd = "API_KEY=supersecret\ncargo build";
        assert_eq!(redact_command(cmd), "API_KEY=<REDACTED>\ncargo build");
    }

    #[test]
    fn nothing_after_flag() {
        let out = redact_command("cmd --password");
        assert_eq!(out, "cmd --password");
    }

    #[test]
    fn operator_resets_redact_next() {
        assert_eq!(
            redact_command("cmd --password; ls -la"),
            "cmd --password; ls -la"
        );
        assert_eq!(
            redact_command("cmd --password | grep foo"),
            "cmd --password | grep foo"
        );
    }

    // ── Concatenated short flag+value & UTF-8 / case safety ──────────────────

    #[test]
    fn concatenated_short_flag_plain_value() {
        assert_eq!(
            redact_command("mysql -u root -ps3cr3t -h localhost"),
            "mysql -u root -p<REDACTED> -h localhost"
        );
    }

    #[test]
    fn concatenated_short_flag_subshell() {
        let out = redact_command("mysql -p$(echo s3cr3t) -h localhost");
        assert_eq!(out, "mysql -p<REDACTED> -h localhost");
    }

    #[test]
    fn uppercase_p_flag_not_redacted() {
        assert_eq!(
            redact_command("scp -P 2222 file user@host:/tmp"),
            "scp -P 2222 file user@host:/tmp"
        );
        assert_eq!(
            redact_command("xargs -P4 -I{} echo {}"),
            "xargs -P4 -I{} echo {}"
        );
    }

    #[test]
    fn multibyte_utf8_after_hyphen_does_not_panic() {
        assert_eq!(redact_command("echo -é"), "echo -é");
        assert_eq!(redact_command("echo -—test"), "echo -—test");
    }

    // ── Backslash inside single quotes ───────────────────────────────────────

    #[test]
    fn backslash_in_single_quotes_does_not_bypass_redaction() {
        assert_eq!(
            redact_command(r"echo 'foo\' --token secret123"),
            r"echo 'foo\' --token <REDACTED>"
        );
    }

    // ── $(...) tokenizer — multi-word subshells stay atomic ─────────────────

    #[test]
    fn subshell_value_with_args() {
        assert_eq!(
            redact_command("curl --token $(cat /tmp/token) https://api.example.com"),
            "curl --token <REDACTED> https://api.example.com"
        );
    }

    #[test]
    fn subshell_value_nested() {
        assert_eq!(
            redact_command("curl --token $(vault kv get -field=token secret/myapp) https://host"),
            "curl --token <REDACTED> https://host"
        );
    }

    #[test]
    fn subshell_value_quoted() {
        assert_eq!(
            redact_command(r#"curl --token "$(cat /tmp/token)" https://api.example.com"#),
            "curl --token <REDACTED> https://api.example.com"
        );
    }

    // ── Backtick command substitution ────────────────────────────────────────

    #[test]
    fn backtick_space_separated() {
        assert_eq!(
            redact_command("curl --token `cat /tmp/token` https://api.example.com"),
            "curl --token <REDACTED> https://api.example.com"
        );
    }

    #[test]
    fn backtick_concatenated_to_flag() {
        assert_eq!(
            redact_command("mysql -p`cat /tmp/pass` -h localhost"),
            "mysql -p<REDACTED> -h localhost"
        );
    }

    #[test]
    fn backtick_with_args_inside() {
        assert_eq!(
            redact_command("curl --token `vault kv get -field=token secret/app` https://host"),
            "curl --token <REDACTED> https://host"
        );
    }

    #[test]
    fn backtick_escaped_inside_does_not_close() {
        let cmd = "curl --token `echo \\`whoami\\`` https://host";
        let out = redact_command(cmd);
        assert_eq!(out, "curl --token <REDACTED> https://host");
    }

    // ── -p overloading note ──────────────────────────────────────────────────

    #[test]
    fn p_flag_overload_ssh_port() {
        let out = redact_command("ssh -p 22 user@host");
        assert_eq!(out, "ssh -p <REDACTED> user@host");
    }
}
