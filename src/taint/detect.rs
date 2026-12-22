//! Shell syntax detectors for taint analysis: redirects, output flags, `tee`,
//! process substitutions (`>(...)`), and embedded subshells.

use std::collections::HashMap;

fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2 {
        let bytes = s.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' || first == b'\'') && first == last {
            return &s[1..s.len() - 1];
        }
    }
    s
}

fn is_non_file_target(raw_target: &str) -> bool {
    let t = strip_matching_quotes(raw_target);
    t.is_empty() || t == "-" || t == "/dev/null"
}

/// Returns true if `raw` contains an unquoted top-level shell output redirection
/// (`>`, `>>`, `>|`, `&>`, `&>>`, or `>& /path`) to a non-`/dev/null` file,
/// ignoring fd duplications/closes (`2>&1`, `>&2`, `>&-`), `<REDACTED>` placeholders,
/// and `>(...)` process substitutions.
pub(super) fn has_file_redirect(raw: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut paren_stack: Vec<(bool, bool)> = Vec::new();
    let mut chars = raw.char_indices().peekable();

    while let Some((idx, c)) = chars.next() {
        let top_level = !in_single && !in_double && !in_backtick && paren_stack.is_empty();
        // Skip literal `<REDACTED>` placeholders so the trailing `>` is never mistaken for a redirect.
        if top_level && c == '<' && raw[idx..].starts_with("<REDACTED>") {
            for _ in 0..("<REDACTED>".len() - 1) {
                chars.next();
            }
            continue;
        }
        match c {
            '\\' if !in_single => {
                chars.next();
            }
            '\'' if !in_double && !in_backtick => in_single = !in_single,
            '"' if !in_single && !in_backtick => in_double = !in_double,
            '`' if !in_single => in_backtick = !in_backtick,
            '$' if !in_single && !in_backtick => {
                if matches!(chars.peek(), Some((_, '('))) {
                    chars.next();
                    paren_stack.push((in_single, in_double));
                    in_single = false;
                    in_double = false;
                }
            }
            '(' if !in_single && !in_double && !in_backtick => {
                paren_stack.push((in_single, in_double));
            }
            ')' if !in_single && !in_double && !in_backtick => {
                if let Some((ps, pd)) = paren_stack.pop() {
                    in_single = ps;
                    in_double = pd;
                }
            }
            '>' if top_level => {
                // `>(...)` is process substitution, not a plain file redirect.
                if matches!(chars.peek(), Some((_, '('))) {
                    chars.next();
                    paren_stack.push((in_single, in_double));
                    continue;
                }
                let mut is_amp_after = false;
                if matches!(chars.peek(), Some((_, '>' | '|'))) {
                    chars.next();
                } else if matches!(chars.peek(), Some((_, '&'))) {
                    chars.next();
                    is_amp_after = true;
                }

                while matches!(chars.peek(), Some((_, ' ' | '\t'))) {
                    chars.next();
                }
                let mut target = String::new();
                let mut t_single = false;
                let mut t_double = false;
                while let Some(&(_, next)) = chars.peek() {
                    if !t_single && !t_double && next.is_ascii_whitespace() {
                        break;
                    }
                    if next == '\'' && !t_double {
                        t_single = !t_single;
                    } else if next == '"' && !t_single {
                        t_double = !t_double;
                    }
                    target.push(next);
                    chars.next();
                }
                if is_amp_after {
                    // `>&1`, `>&2`, `>&-`, `3>&1-` (fd move) are fd operations; `>& /tmp/file` writes a file.
                    let unquoted = strip_matching_quotes(&target);
                    let fd_digits = unquoted.strip_suffix('-').unwrap_or(unquoted);
                    if unquoted.is_empty()
                        || unquoted == "-"
                        || (!fd_digits.is_empty()
                            && fd_digits.chars().all(|ch| ch.is_ascii_digit()))
                    {
                        continue;
                    }
                }
                if !is_non_file_target(&target) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Extract inner command slices for unquoted top-level `>(...)` process substitutions.
pub(super) fn extract_output_proc_subs(raw: &str) -> Vec<&str> {
    if !raw.contains(">(") {
        return Vec::new();
    }
    let paren_matches = build_paren_match_map(raw);
    let mut out = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    let mut idx = 0;

    while idx < raw.len() {
        let rest = &raw[idx..];
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if ch == '\\' && !in_single {
            idx += 1;
            if let Some(next) = raw[idx..].chars().next() {
                idx += next.len_utf8();
            }
            continue;
        }
        if ch == '\'' && !in_double && !in_backtick {
            in_single = !in_single;
            idx += 1;
            continue;
        }
        if ch == '"' && !in_single && !in_backtick {
            in_double = !in_double;
            idx += 1;
            continue;
        }
        if ch == '`' && !in_single {
            in_backtick = !in_backtick;
            idx += 1;
            continue;
        }
        if !in_single && !in_double && !in_backtick && rest.starts_with(">(") {
            if let Some(&close) = paren_matches.get(&(idx + 1)) {
                out.push(&raw[idx + 2..close]);
                idx = close + 1;
                continue;
            }
        }
        idx += ch.len_utf8();
    }
    out
}

/// Extract inner command slices of subshells (`(...)`, `$(...)`, `<(...)`, `>(...)`, `` `...` ``)
/// that contain `<REDACTED>`.
pub(super) fn extract_redacted_subshells(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let trimmed = raw.trim();
    if trimmed.starts_with('(') && trimmed.ends_with(')') && trimmed.len() >= 2 {
        let map = build_paren_match_map(trimmed);
        let mut parens = 0usize;
        let len = trimmed.len();
        while parens * 2 < len && map.get(&parens) == Some(&(len - 1 - parens)) {
            parens += 1;
        }
        if parens > 0 {
            let inner = &trimmed[parens..len - parens];
            if inner.contains("<REDACTED>") {
                out.push(inner);
                return out;
            }
        }
    }

    if !raw.contains("$(") && !raw.contains("<(") && !raw.contains(">(") && !raw.contains('`') {
        return out;
    }

    let paren_matches = build_paren_match_map(raw);
    let backtick_matches = build_backtick_match_map(raw);

    let mut in_single = false;
    let mut in_double = false;
    let mut idx = 0;
    while idx < raw.len() {
        let rest = &raw[idx..];
        let Some(ch) = rest.chars().next() else {
            break;
        };
        if ch == '\\' && !in_single {
            idx += 1;
            if let Some(next) = raw[idx..].chars().next() {
                idx += next.len_utf8();
            }
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            idx += 1;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            idx += 1;
            continue;
        }
        let is_subshell_start = (!in_single && rest.starts_with("$("))
            || (!in_single && !in_double && (rest.starts_with("<(") || rest.starts_with(">(")));
        if is_subshell_start {
            if let Some(&close) = paren_matches.get(&(idx + 1)) {
                let inner = &raw[idx + 2..close];
                if inner.contains("<REDACTED>") {
                    out.push(inner);
                }
                idx = close + 1;
                continue;
            }
        }
        if !in_single && ch == '`' {
            if let Some(&close) = backtick_matches.get(&idx) {
                let inner = &raw[idx + 1..close];
                if inner.contains("<REDACTED>") {
                    out.push(inner);
                }
                idx = close + 1;
                continue;
            }
        }
        idx += ch.len_utf8();
    }
    out
}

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

/// Split a step into whitespace-separated tokens, keeping quoted strings and `(...)`
/// groups intact so arguments like `tee "/dev/null"` or `tee >(curl ...)` stay single tokens.
fn split_step_args(raw: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut paren_depth: usize = 0;
    let mut start: Option<usize> = None;

    let mut iter = raw.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        let top = !in_single && !in_double && paren_depth == 0;
        if ch.is_ascii_whitespace() && top {
            if let Some(s) = start.take() {
                tokens.push(&raw[s..idx]);
            }
            continue;
        }
        if start.is_none() {
            start = Some(idx);
        }
        match ch {
            '\\' if !in_single => {
                iter.next();
            }
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '(' if !in_single && !in_double => paren_depth += 1,
            ')' if !in_single && !in_double && paren_depth > 0 => paren_depth -= 1,
            _ => {}
        }
    }
    if let Some(s) = start {
        tokens.push(&raw[s..]);
    }
    tokens
}

/// Return tokens after the invoked `tool` basename (skipping leading wrappers like `sudo`/`env`).
fn args_after_tool<'a>(tool: &str, tokens: &'a [&'a str]) -> &'a [&'a str] {
    if let Some(pos) = tokens.iter().position(|t| {
        let cleaned = t.trim_start_matches('(');
        cleaned.rsplit('/').next().unwrap_or(cleaned) == tool
    }) {
        &tokens[pos + 1..]
    } else if !tokens.is_empty() {
        &tokens[1..]
    } else {
        &[]
    }
}

/// Returns true if `raw` passes a tool-specific output-file flag.
pub(super) fn has_output_flag(tool: &str, raw: &str) -> bool {
    let tokens = split_step_args(raw);
    let args = args_after_tool(tool, &tokens);
    let mut iter = args.iter().copied().peekable();
    while let Some(tok) = iter.next() {
        match tool {
            "curl" => {
                if tok == "-o" || tok == "--output" {
                    if let Some(arg) = iter.peek() {
                        if !is_non_file_target(arg) {
                            return true;
                        }
                    }
                } else if tok == "-O" || tok == "--remote-name" {
                    return true;
                } else if let Some(val) = tok
                    .strip_prefix("--output=")
                    .or_else(|| tok.strip_prefix("-o").filter(|v| !v.is_empty()))
                {
                    if !is_non_file_target(val) {
                        return true;
                    }
                }
            }
            "wget" => {
                if tok == "-O" || tok == "--output-document" {
                    if let Some(arg) = iter.peek() {
                        if !is_non_file_target(arg) {
                            return true;
                        }
                    }
                } else if let Some(val) = tok
                    .strip_prefix("--output-document=")
                    .or_else(|| tok.strip_prefix("-O").filter(|v| !v.is_empty()))
                {
                    if !is_non_file_target(val) {
                        return true;
                    }
                }
            }
            "openssl" => {
                if tok == "-out" {
                    if let Some(arg) = iter.peek() {
                        if !is_non_file_target(arg) {
                            return true;
                        }
                    }
                }
            }
            "gpg" | "gpg2" => {
                if tok == "-o" || tok == "--output" {
                    if let Some(arg) = iter.peek() {
                        if !is_non_file_target(arg) {
                            return true;
                        }
                    }
                } else if let Some(val) = tok
                    .strip_prefix("--output=")
                    .or_else(|| tok.strip_prefix("-o").filter(|v| !v.is_empty()))
                {
                    if !is_non_file_target(val) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Returns true if `tee` has at least one non-`/dev/null` file argument (ignoring
/// flags, redirections like `2>/dev/null`, and `>(...)` process substitutions).
pub(super) fn tee_writes_file(raw: &str) -> bool {
    let tokens = split_step_args(raw);
    let args = args_after_tool("tee", &tokens);
    let mut skip_redirect_target = false;
    for &tok in args {
        if skip_redirect_target {
            skip_redirect_target = false;
            continue;
        }
        if matches!(tok, ">" | ">>" | ">|" | "&>" | "&>>" | "1>" | "2>" | "2>>") {
            skip_redirect_target = true;
            continue;
        }
        if tok.starts_with(">(") || tok.starts_with("<(") || tok.contains('>') || tok.contains('<')
        {
            continue;
        }
        if tok.starts_with('-') {
            continue;
        }
        if !is_non_file_target(tok) {
            return true;
        }
    }
    false
}
