//! Scrub credential-like values from shell commands before they are stored.
//!
//! ## Coverage
//!
//! | Pattern                            | Example                                         | Outcome                                            |
//! |------------------------------------|-------------------------------------------------|----------------------------------------------------|
//! | flag + space + value               | `mysql -p s3cr3t`                               | `mysql -p <REDACTED>`                              |
//! | flag=value                         | `curl --token=abc`                              | `curl --token=<REDACTED>`                          |
//! | concatenated short flag+value      | `mysql -ps3cr3t`                                | `mysql -p<REDACTED>`                               |
//! | URL userinfo & query params        | `rtsp://admin:pw@192.168.1.64:554/stream`       | `rtsp://admin:<REDACTED>@192.168.1.64:554/stream`  |
//! | `user:pass` flag (`-u`/`--user`)   | `curl -u admin:hunter2 https://api.x`           | `curl -u admin:<REDACTED> https://api.x`           |
//! | sensitive HTTP header (`-H`)       | `curl -H "Authorization: Bearer tok" https://x` | `curl -H "Authorization: Bearer <REDACTED>" …`     |
//! | env-var assignment                 | `API_KEY=xyz ./deploy.sh`                       | `API_KEY=<REDACTED> ./deploy.sh`                   |
//! | command-substitution value         | `curl --token $(cat /tmp/tok)`                  | `curl --token <REDACTED>`                          |
//! | embedded subshells / `sh -c`       | `echo $(curl --token secret https://x)`         | `echo $(curl --token <REDACTED> https://x)`        |
//! | known secret token prefixes        | `ghp_...`, `sk-ant-...`, `AKIA...`, JWT `eyJ…`  | `<REDACTED>`                                       |
//!
//! `-p` (both space-separated and concatenated) is scoped to password-accepting tools
//! (`mysql`, `psql`, `redis-cli`, `mongo`, `smbclient`, `7z`, `zip`, `unzip`, …) so
//! `mkdir -p`, `find -print`, `docker run -p`, `cp -pr`, `git log -p`, and `ssh -p`
//! are preserved verbatim.

mod patterns;
mod tokenize;

#[cfg(test)]
mod tests;

use patterns::{
    is_header_flag, is_secret_env_name, is_secret_long_flag, is_shell_interpreter,
    is_userpass_flag, redact_header_value, redact_inline_secrets, redact_userpass_value,
    split_ansi_affixes, tool_uses_short_p_for_password, unwrap_quotes, wrap_quotes,
};
use std::collections::HashMap;
use tokenize::{tokenize, Segment};

/// Hard recursion bound for nested subshells (`$(...)`, `(...)`, `` `...` ``, `sh -c`).
const MAX_RECURSION_DEPTH: usize = 16;

#[derive(Clone, Copy, PartialEq)]
enum NextAction {
    None,
    RedactAll,
    RedactUserPass,
    RedactHeader,
    RedactShellCmd,
}

/// Scrub credentials from a full shell command string, preserving original spacing and newlines.
pub(crate) fn redact_command(cmd: &str) -> String {
    redact_command_depth(cmd, 0)
}

fn redact_command_depth(cmd: &str, depth: usize) -> String {
    let segments = tokenize(cmd);
    let mut out = String::with_capacity(cmd.len());

    // Process one pipeline/control-flow step at a time so `-p` sensitivity is scoped
    // accurately to each step's own extracted tool (even across `&&`, `|`, `|&`, `&`, `;`, or `sudo`).
    let mut i = 0;
    while i < segments.len() {
        let step_end = segments[i..]
            .iter()
            .position(|seg| {
                matches!(seg, Segment::Operator(_))
                    || matches!(seg, Segment::Whitespace(ws) if ws.contains('\n') || ws.contains('\r'))
            })
            .map(|off| i + off)
            .unwrap_or(segments.len());

        let step_slice = &segments[i..step_end];
        let step_text: String = step_slice
            .iter()
            .map(|seg| match seg {
                Segment::Word(s) | Segment::Whitespace(s) | Segment::Operator(s) => s.as_str(),
            })
            .collect();
        let tool = crate::parse::extract_tool(&step_text);
        let short_p_is_secret = tool_uses_short_p_for_password(&tool);
        let is_shell = is_shell_interpreter(&tool);

        redact_step(step_slice, &tool, short_p_is_secret, is_shell, depth, &mut out);

        // Emit the boundary delimiter itself (operator or newline whitespace).
        if step_end < segments.len() {
            match &segments[step_end] {
                Segment::Word(s) | Segment::Whitespace(s) | Segment::Operator(s) => {
                    out.push_str(s);
                }
            }
            i = step_end + 1;
        } else {
            break;
        }
    }

    out
}

/// Returns true if `token` is a curl short-flag cluster whose trailing flag is `u`, `U`, or `H`
/// preceded only by boolean short curl flags (e.g. `-su`, `-sSH`, `-kLHu`).
fn curl_clustered_trailing_flag(token: &str) -> Option<char> {
    let rest = token.strip_prefix('-')?;
    if rest.starts_with('-') || rest.len() < 2 {
        return None;
    }
    let bytes = rest.as_bytes();
    let last = *bytes.last()? as char;
    if !matches!(last, 'u' | 'U' | 'H') {
        return None;
    }
    let prefix_ok = bytes[..bytes.len() - 1].iter().all(|&b| {
        matches!(
            b,
            b's' | b'S' | b'L' | b'k' | b'f' | b'i' | b'I' | b'v' | b'N' | b'g' | b'q' | b'4'
                | b'6' | b'0' | b'G' | b'J' | b'O' | b'R' | b'B' | b'a' | b'l' | b'n' | b'j'
        )
    });
    if prefix_ok {
        Some(last)
    } else {
        None
    }
}

fn redact_step(
    segments: &[Segment],
    tool: &str,
    short_p_is_secret: bool,
    is_shell: bool,
    depth: usize,
    out: &mut String,
) {
    let mut next_action = NextAction::None;
    let mut in_env_wrapper = false;

    for seg in segments {
        match seg {
            Segment::Whitespace(ws) => out.push_str(ws),
            Segment::Operator(op) => {
                next_action = NextAction::None;
                in_env_wrapper = false;
                out.push_str(op);
            }
            Segment::Word(raw_token) => {
                let (ansi_pre, token, ansi_suf) = split_ansi_affixes(raw_token);

                match next_action {
                    NextAction::RedactAll => {
                        out.push_str(ansi_pre);
                        out.push_str("<REDACTED>");
                        out.push_str(ansi_suf);
                        next_action = NextAction::None;
                        continue;
                    }
                    NextAction::RedactUserPass => {
                        out.push_str(ansi_pre);
                        out.push_str(&redact_userpass_value(token));
                        out.push_str(ansi_suf);
                        next_action = NextAction::None;
                        continue;
                    }
                    NextAction::RedactHeader => {
                        out.push_str(ansi_pre);
                        out.push_str(&redact_header_value(token));
                        out.push_str(ansi_suf);
                        next_action = NextAction::None;
                        continue;
                    }
                    NextAction::RedactShellCmd => {
                        next_action = NextAction::None;
                        out.push_str(ansi_pre);
                        if depth < MAX_RECURSION_DEPTH {
                            let (q, inner) = unwrap_quotes(token);
                            let scrubbed = redact_command_depth(inner, depth + 1);
                            out.push_str(&wrap_quotes(q, &scrubbed));
                        } else {
                            out.push_str(&redact_inline_secrets(token));
                        }
                        out.push_str(ansi_suf);
                        continue;
                    }
                    NextAction::None => {}
                }

                // Track `env` wrapper so `env -S "..."` / `env --split-string="..."` is recursively scrubbed.
                let unescaped_base = token.trim_start_matches('\\').rsplit('/').next().unwrap_or(token);
                if unescaped_base == "env" && !in_env_wrapper {
                    in_env_wrapper = true;
                } else if in_env_wrapper {
                    if token == "--" {
                        in_env_wrapper = false;
                    } else if token == "-S" || token == "--split-string" {
                        out.push_str(raw_token);
                        next_action = NextAction::RedactShellCmd;
                        in_env_wrapper = false;
                        continue;
                    } else if let Some(val) = token.strip_prefix("--split-string=") {
                        out.push_str(ansi_pre);
                        out.push_str("--split-string=");
                        if depth < MAX_RECURSION_DEPTH {
                            let (q, inner) = unwrap_quotes(val);
                            let scrubbed = redact_command_depth(inner, depth + 1);
                            out.push_str(&wrap_quotes(q, &scrubbed));
                        } else {
                            out.push_str(&redact_inline_secrets(val));
                        }
                        out.push_str(ansi_suf);
                        in_env_wrapper = false;
                        continue;
                    } else if !token.starts_with('-') && !token.contains('=') {
                        in_env_wrapper = false;
                    }
                }

                // ── Quoted env assignment: `export "API_KEY=secret"` / `export 'TOKEN=abc'` ──
                let (outer_q, inner_tok) = unwrap_quotes(token);
                if outer_q.is_some() {
                    if let Some((key, value)) = inner_tok.split_once('=') {
                        if !key.starts_with('-') && is_secret_env_name(key) {
                            let replaced = if value.is_empty() {
                                format!("{key}=")
                            } else {
                                format!("{key}=<REDACTED>")
                            };
                            out.push_str(ansi_pre);
                            out.push_str(&wrap_quotes(outer_q, &replaced));
                            out.push_str(ansi_suf);
                            continue;
                        }
                    }
                }

                // ── flag=value or ENV=value ──
                if let Some((flag, value)) = token.split_once('=') {
                    if is_secret_long_flag(flag) || (short_p_is_secret && flag == "-p") {
                        out.push_str(ansi_pre);
                        out.push_str(flag);
                        if value.is_empty() {
                            out.push('=');
                        } else {
                            out.push_str("=<REDACTED>");
                        }
                        out.push_str(ansi_suf);
                        continue;
                    }
                    if is_userpass_flag(flag) {
                        out.push_str(ansi_pre);
                        out.push_str(flag);
                        out.push('=');
                        out.push_str(&redact_userpass_value(value));
                        out.push_str(ansi_suf);
                        continue;
                    }
                    if is_header_flag(flag) {
                        out.push_str(ansi_pre);
                        out.push_str(flag);
                        out.push('=');
                        out.push_str(&redact_header_value(value));
                        out.push_str(ansi_suf);
                        continue;
                    }
                    if !flag.starts_with('-') && is_secret_env_name(flag) {
                        out.push_str(ansi_pre);
                        out.push_str(flag);
                        if value.is_empty() {
                            out.push('=');
                        } else {
                            out.push_str("=<REDACTED>");
                        }
                        out.push_str(ansi_suf);
                        continue;
                    }
                    // Non-secret `KEY=value` (e.g. `OUT=$(curl --token secret ...)` or URLs):
                    // preserve key and inspect value for subcommands + inline secrets.
                    if !flag.starts_with('-') && patterns::is_valid_env_ident(flag) {
                        out.push_str(ansi_pre);
                        out.push_str(flag);
                        out.push('=');
                        out.push_str(&redact_word_payload(value, depth));
                        out.push_str(ansi_suf);
                        continue;
                    }
                }

                // ── Curl combined short flags ending with `-u`, `-U`, or `-H` (e.g. `-su`, `-sH`) ──
                if tool == "curl" {
                    if let Some(trailing) = curl_clustered_trailing_flag(token) {
                        out.push_str(raw_token);
                        next_action = match trailing {
                            'u' | 'U' => NextAction::RedactUserPass,
                            'H' => NextAction::RedactHeader,
                            _ => NextAction::None,
                        };
                        continue;
                    }
                }

                // ── Concatenated short flags: -ps3cr3t, -uadmin:pw, -Uuser:pw, -H"Auth:..." ──
                if token.starts_with('-') && !token.starts_with("--") {
                    let mut chars = token.chars();
                    if let (Some('-'), Some(flag_ch), Some(_)) =
                        (chars.next(), chars.next(), chars.next())
                    {
                        if short_p_is_secret && flag_ch == 'p' {
                            out.push_str(ansi_pre);
                            out.push_str("-p<REDACTED>");
                            out.push_str(ansi_suf);
                            continue;
                        }
                        if flag_ch == 'u' || flag_ch == 'U' {
                            let rest = &token[2..]; // '-' and 'u'/'U' are 1-byte ASCII
                            if rest.contains(':') {
                                out.push_str(ansi_pre);
                                out.push('-');
                                out.push(flag_ch);
                                out.push_str(&redact_userpass_value(rest));
                                out.push_str(ansi_suf);
                                continue;
                            }
                        }
                        if flag_ch == 'H' {
                            let rest = &token[2..]; // '-' and 'H' are 1-byte ASCII
                            out.push_str(ansi_pre);
                            out.push_str("-H");
                            out.push_str(&redact_header_value(rest));
                            out.push_str(ansi_suf);
                            continue;
                        }
                    }
                }

                // ── Standalone flags consuming the next token ──
                if is_secret_long_flag(token) || (short_p_is_secret && token == "-p") {
                    out.push_str(raw_token);
                    next_action = NextAction::RedactAll;
                    continue;
                }
                if is_userpass_flag(token) {
                    out.push_str(raw_token);
                    next_action = NextAction::RedactUserPass;
                    continue;
                }
                if is_header_flag(token) {
                    out.push_str(raw_token);
                    next_action = NextAction::RedactHeader;
                    continue;
                }
                if is_shell && token == "-c" {
                    out.push_str(raw_token);
                    next_action = NextAction::RedactShellCmd;
                    continue;
                }

                // ── Embedded subcommands (`(...)`, `$(...)`, `<(...)`, `` `...` ``) & inline rules ──
                out.push_str(ansi_pre);
                out.push_str(&redact_word_payload(token, depth));
                out.push_str(ansi_suf);
            }
        }
    }
}

/// Scrub embedded subshells/substitutions inside a non-secret word, then apply inline secret rules.
fn redact_word_payload(token: &str, depth: usize) -> String {
    let after_sub = if depth < MAX_RECURSION_DEPTH {
        redact_embedded_subcommands(token, depth)
    } else {
        token.to_string()
    };
    redact_inline_secrets(&after_sub)
}

/// Recursively redact commands inside:
/// - whole-word grouped subshells `(...)` (unwrapping redundant `((...))` iteratively)
/// - process substitutions `<(...)` / `>(...)`
/// - command substitutions `$(...)` (unquoted or inside double quotes, with quote-context stack)
/// - backtick substitutions `` `...` `` (unquoted or inside double quotes)
fn redact_embedded_subcommands(token: &str, depth: usize) -> String {
    // Whole-word grouped subshell `(...)` — unwrap arbitrary redundant `((...))` layers
    // iteratively so depth bombs like `(((((((((curl --token secret)))))))))` neither blow
    // the stack nor bypass `MAX_RECURSION_DEPTH`.
    if token.starts_with('(') && token.ends_with(')') && token.len() >= 2 {
        let map = build_paren_match_map(token);
        let mut parens = 0usize;
        let len = token.len();
        while parens * 2 < len && map.get(&parens) == Some(&(len - 1 - parens)) {
            parens += 1;
        }
        if parens > 0 {
            let inner = &token[parens..len - parens];
            let scrubbed = redact_command_depth(inner, depth + 1);
            let mut out = String::with_capacity(scrubbed.len() + parens * 2);
            for _ in 0..parens {
                out.push('(');
            }
            out.push_str(&scrubbed);
            for _ in 0..parens {
                out.push(')');
            }
            return out;
        }
    }

    if !token.contains("$(")
        && !token.contains("<(")
        && !token.contains(">(")
        && !token.contains('`')
    {
        return token.to_string();
    }

    // Single-pass O(N) paren & backtick match tables prevent quadratic DoS on unclosed openers
    // and track nested quote contexts inside `$(...)` inside double quotes.
    let paren_matches = build_paren_match_map(token);
    let backtick_matches = build_backtick_match_map(token);

    let mut out = String::with_capacity(token.len());
    let mut in_single = false;
    let mut in_double = false;
    let mut idx = 0;

    while idx < token.len() {
        let rest = &token[idx..];
        let Some(ch) = rest.chars().next() else {
            break;
        };

        if ch == '\\' && !in_single {
            out.push(ch);
            idx += 1;
            if let Some(next) = token[idx..].chars().next() {
                out.push(next);
                idx += next.len_utf8();
            }
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            out.push(ch);
            idx += 1;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            out.push(ch);
            idx += 1;
            continue;
        }

        // `$(...)` (outside single quotes) or `<(...)` / `>(...)` (unquoted)
        let sub_prefix = if !in_single && rest.starts_with("$(") {
            Some("$(")
        } else if !in_single && !in_double && rest.starts_with("<(") {
            Some("<(")
        } else if !in_single && !in_double && rest.starts_with(">(") {
            Some(">(")
        } else {
            None
        };

        if let Some(prefix) = sub_prefix {
            let open_paren_pos = idx + 1; // byte index of '(' in "$("/"<("/">("
            if let Some(&close) = paren_matches.get(&open_paren_pos) {
                let inner_start = idx + prefix.len();
                let inner = &token[inner_start..close];
                let scrubbed = redact_command_depth(inner, depth + 1);
                out.push_str(prefix);
                out.push_str(&scrubbed);
                out.push(')');
                idx = close + 1;
                continue;
            }
        }

        // Backtick command substitution `` `...` `` (outside single quotes)
        if !in_single && ch == '`' {
            if let Some(&close) = backtick_matches.get(&idx) {
                let inner = &token[idx + 1..close];
                let scrubbed = redact_command_depth(inner, depth + 1);
                out.push('`');
                out.push_str(&scrubbed);
                out.push('`');
                idx = close + 1;
                continue;
            }
        }

        out.push(ch);
        idx += ch.len_utf8();
    }

    out
}

/// Build an O(N) map from each open `(` byte index to its matching close `)` byte index,
/// maintaining a shell quote-context stack across nested `$(...)`, `(...)`, `<(...)`, `>(...)`.
fn build_paren_match_map(s: &str) -> HashMap<usize, usize> {
    let mut map = HashMap::new();
    let mut stack: Vec<(usize, bool, bool)> = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut iter = s.char_indices().peekable();

    while let Some((off, ch)) = iter.next() {
        match ch {
            '\\' if !in_single => {
                iter.next();
            }
            '\'' if !in_double && !in_backtick => in_single = !in_single,
            '"' if !in_single && !in_backtick => in_double = !in_double,
            '`' if !in_single => in_backtick = !in_backtick,
            '$' if !in_single && !in_backtick => {
                if let Some(&(paren_off, '(')) = iter.peek() {
                    iter.next();
                    stack.push((paren_off, in_single, in_double));
                    in_single = false;
                    in_double = false;
                }
            }
            '(' if !in_single && !in_double && !in_backtick => {
                stack.push((off, in_single, in_double));
            }
            ')' if !in_single && !in_double && !in_backtick => {
                if let Some((open_off, prev_s, prev_d)) = stack.pop() {
                    map.insert(open_off, off);
                    in_single = prev_s;
                    in_double = prev_d;
                }
            }
            _ => {}
        }
    }
    map
}

/// Build an O(N) map from each opening backtick byte index to its matching closing backtick index
/// (ignoring backticks inside single quotes or escaped with `\`).
fn build_backtick_match_map(s: &str) -> HashMap<usize, usize> {
    let mut map = HashMap::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut open_bt: Option<usize> = None;
    let mut iter = s.char_indices();

    while let Some((off, ch)) = iter.next() {
        if let Some(start) = open_bt {
            if ch == '\\' {
                iter.next();
            } else if ch == '`' {
                map.insert(start, off);
                open_bt = None;
            }
            continue;
        }
        match ch {
            '\\' if !in_single => {
                iter.next();
            }
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '`' if !in_single => open_bt = Some(off),
            _ => {}
        }
    }
    map
}
