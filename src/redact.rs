//! Scrub credential-like values from shell commands before they are stored.
//!
//! ## Coverage
//!
//! | Pattern                            | Example                                         | Outcome                                            |
//! |------------------------------------|-------------------------------------------------|----------------------------------------------------|
//! | flag + space + value               | `mysql -p s3cr3t`                               | `mysql -p <REDACTED>`                              |
//! | flag=value                         | `curl --token=abc`                              | `curl --token=<REDACTED>`                          |
//! | concatenated short flag+value      | `mysql -ps3cr3t`                                | `mysql -p<REDACTED>`                               |
//! | URL userinfo                       | `rtsp://admin:pw@192.168.1.64:554/stream`       | `rtsp://admin:<REDACTED>@192.168.1.64:554/stream`  |
//! | `user:pass` flag (`-u`/`--user`)   | `curl -u admin:hunter2 https://api.x`           | `curl -u admin:<REDACTED> https://api.x`           |
//! | sensitive HTTP header (`-H`)       | `curl -H "Authorization: Bearer tok" https://x` | `curl -H "Authorization: Bearer <REDACTED>" …`     |
//! | env-var assignment                 | `API_KEY=xyz ./deploy.sh`                       | `API_KEY=<REDACTED> ./deploy.sh`                   |
//! | command-substitution value         | `curl --token $(cat /tmp/tok)`                  | `curl --token <REDACTED>`                          |
//! | known secret token prefixes        | `ghp_...`, `sk-ant-...`, `AKIA...`, JWT `eyJ…`  | `<REDACTED>`                                       |
//!
//! `-p` (both space-separated and concatenated) is scoped to password-accepting tools
//! (`mysql`, `psql`, `redis-cli`, `mongo`, `smbclient`, `7z`, `zip`, `unzip`, …) so
//! `mkdir -p`, `find -print`, `docker run -p`, `cp -pr`, `git log -p`, and `ssh -p`
//! are preserved verbatim.

/// Long flags (matched case-insensitively) whose next token or `=value` is a secret.
const SECRET_LONG_FLAGS: &[&str] = &[
    "--password",
    "--passwd",
    "--pass",
    "--passphrase",
    "--pwd",
    "--secret",
    "--secret-key",
    "--secret-access-key",
    "--token",
    "--session-token",
    "--refresh-token",
    "--jwt",
    "--credential",
    "--credentials",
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

/// Tools for which `-p` (and concatenated `-p<val>`) denotes a password rather than
/// parents / port / print / patch / preserve.
const SHORT_P_PASSWORD_TOOLS: &[&str] = &[
    "mysql",
    "mysqldump",
    "mysqladmin",
    "psql",
    "mongo",
    "mongosh",
    "redis-cli",
    "smbclient",
    "7z",
    "7za",
    "7zr",
    "zip",
    "unzip",
    "rdesktop",
    "xfreerdp",
    "curlftpfs",
    "sshpass",
];

/// Flags that carry `user:pass` credentials (only the `:pass` half is redacted).
const USERPASS_FLAGS: &[&str] = &["-u", "--user", "--userinfo"];

/// HTTP header names (lowercased) whose values carry credentials.
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "cookie",
    "set-cookie",
];

/// Substrings that, when found in the KEY part of a KEY=VALUE token, mark the
/// VALUE for redaction.
const SECRET_ENV_SUBSTRINGS: &[&str] = &[
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "TOKEN",
    "API_KEY",
    "APIKEY",
    "AUTH",
    "BEARER",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "SIGNING_KEY",
    "CLIENT_SECRET",
];

fn is_secret_long_flag(s: &str) -> bool {
    if !s.starts_with("--") {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    SECRET_LONG_FLAGS.iter().any(|f| *f == lower)
}

fn is_userpass_flag(s: &str) -> bool {
    if s.starts_with("--") {
        let lower = s.to_ascii_lowercase();
        USERPASS_FLAGS.iter().any(|f| *f == lower)
    } else {
        s == "-u"
    }
}

fn is_header_flag(s: &str) -> bool {
    if s.starts_with("--") {
        s.eq_ignore_ascii_case("--header")
    } else {
        s == "-H"
    }
}

fn is_secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if upper == "PWD" || upper == "OLDPWD" {
        return false;
    }
    SECRET_ENV_SUBSTRINGS.iter().any(|s| upper.contains(s))
        || upper.ends_with("_PWD")
        || upper == "PGPWD"
        || upper.ends_with("_KEY")
}

fn tool_uses_short_p_for_password(tool: &str) -> bool {
    SHORT_P_PASSWORD_TOOLS.contains(&tool)
}

#[derive(Debug, PartialEq)]
enum Segment {
    Word(String),
    Whitespace(String),
    Operator(String),
}

#[derive(Clone, Copy, PartialEq)]
enum NextAction {
    None,
    RedactAll,
    RedactUserPass,
    RedactHeader,
}

/// Scrub credentials from a full shell command string, preserving original spacing and newlines.
pub fn redact_command(cmd: &str) -> String {
    let segments = tokenize(cmd);
    let mut out = String::with_capacity(cmd.len());

    // Process one pipeline/control-flow step at a time so `-p` sensitivity is scoped
    // accurately to each step's own extracted tool (even across `&&`, `|`, `;`, or `sudo`).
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

        redact_step(step_slice, short_p_is_secret, &mut out);

        // Emit the boundary delimiter itself (operator or newline whitespace)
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

fn redact_step(segments: &[Segment], short_p_is_secret: bool, out: &mut String) {
    let mut next_action = NextAction::None;

    for seg in segments {
        match seg {
            Segment::Whitespace(ws) => out.push_str(ws),
            Segment::Operator(op) => {
                next_action = NextAction::None;
                out.push_str(op);
            }
            Segment::Word(token) => {
                match next_action {
                    NextAction::RedactAll => {
                        out.push_str("<REDACTED>");
                        next_action = NextAction::None;
                        continue;
                    }
                    NextAction::RedactUserPass => {
                        out.push_str(&redact_userpass_value(token));
                        next_action = NextAction::None;
                        continue;
                    }
                    NextAction::RedactHeader => {
                        out.push_str(&redact_header_value(token));
                        next_action = NextAction::None;
                        continue;
                    }
                    NextAction::None => {}
                }

                // ── flag=value or ENV=value ──
                if let Some((flag, value)) = token.split_once('=') {
                    if is_secret_long_flag(flag) || (short_p_is_secret && flag == "-p") {
                        out.push_str(flag);
                        out.push_str("=<REDACTED>");
                        continue;
                    }
                    if is_userpass_flag(flag) {
                        out.push_str(flag);
                        out.push('=');
                        out.push_str(&redact_userpass_value(value));
                        continue;
                    }
                    if is_header_flag(flag) {
                        out.push_str(flag);
                        out.push('=');
                        out.push_str(&redact_header_value(value));
                        continue;
                    }
                    if !flag.starts_with('-') && is_secret_env_name(flag) {
                        out.push_str(flag);
                        out.push_str("=<REDACTED>");
                        continue;
                    }
                }

                // ── Concatenated short flags: -ps3cr3t (for password tools) or -uadmin:pw ──
                if token.starts_with('-') && !token.starts_with("--") {
                    let mut chars = token.chars();
                    if let (Some('-'), Some(flag_ch), Some(_)) =
                        (chars.next(), chars.next(), chars.next())
                    {
                        if short_p_is_secret && flag_ch == 'p' {
                            out.push_str("-p<REDACTED>");
                            continue;
                        }
                        if flag_ch == 'u' {
                            let rest = &token[2..]; // '-' and 'u' are both 1-byte ASCII
                            if rest.contains(':') {
                                out.push_str("-u");
                                out.push_str(&redact_userpass_value(rest));
                                continue;
                            }
                        }
                    }
                }

                // ── Standalone flags consuming the next token ──
                if is_secret_long_flag(token) || (short_p_is_secret && token == "-p") {
                    out.push_str(token);
                    next_action = NextAction::RedactAll;
                    continue;
                }
                if is_userpass_flag(token) {
                    out.push_str(token);
                    next_action = NextAction::RedactUserPass;
                    continue;
                }
                if is_header_flag(token) {
                    out.push_str(token);
                    next_action = NextAction::RedactHeader;
                    continue;
                }

                // ── Inline rules: URL userinfo and known secret token prefixes ──
                let scrubbed = redact_inline_secrets(token);
                out.push_str(&scrubbed);
            }
        }
    }
}

/// Strip matching outer single or double quotes, returning `(quote_char, inner)`.
fn unwrap_quotes(s: &str) -> (Option<char>, &str) {
    if s.len() >= 2 {
        let bytes = s.as_bytes();
        let first = bytes[0] as char;
        let last = bytes[bytes.len() - 1] as char;
        if (first == '"' || first == '\'') && first == last {
            return (Some(first), &s[1..s.len() - 1]);
        }
    }
    (None, s)
}

fn wrap_quotes(q: Option<char>, inner: &str) -> String {
    match q {
        Some(ch) => format!("{ch}{inner}{ch}"),
        None => inner.to_string(),
    }
}

/// For `-u user:pass` / `-u "admin:hunter2"`, redact only the password half after `:`.
/// Leaves bare usernames (e.g. `mysql -u root`) untouched.
fn redact_userpass_value(token: &str) -> String {
    let (q, inner) = unwrap_quotes(token);
    if let Some((user, pass)) = inner.split_once(':') {
        if !pass.is_empty() {
            return wrap_quotes(q, &format!("{user}:<REDACTED>"));
        }
    }
    token.to_string()
}

/// For `-H "Authorization: Bearer sk-..."` / `--header="X-Api-Key: abc"`, keep the header
/// name (and optional auth scheme word like `Bearer`/`Basic`) and redact the credential.
fn redact_header_value(token: &str) -> String {
    let (q, inner) = unwrap_quotes(token);
    if let Some((name, val)) = inner.split_once(':') {
        let name_lower = name.trim().to_ascii_lowercase();
        if SENSITIVE_HEADERS.contains(&name_lower.as_str()) {
            let trimmed_val = val.trim();
            if trimmed_val.is_empty() {
                return token.to_string();
            }
            let redacted_val =
                if matches!(name_lower.as_str(), "authorization" | "proxy-authorization") {
                    // Preserve auth scheme (`Bearer`, `Basic`, `Token`, `Digest`) when present
                    if let Some((scheme, _rest)) = trimmed_val.split_once(char::is_whitespace) {
                        format!("{scheme} <REDACTED>")
                    } else {
                        "<REDACTED>".to_string()
                    }
                } else {
                    "<REDACTED>".to_string()
                };
            return wrap_quotes(q, &format!("{name}: {redacted_val}"));
        }
    }
    redact_inline_secrets(token)
}

/// Scrub URL userinfo passwords (`scheme://user:pass@host`) and known high-confidence
/// secret token prefixes (`sk-ant-...`, `ghp_...`, `AKIA...`, JWT `eyJ...`, etc.).
fn redact_inline_secrets(token: &str) -> String {
    let after_url = redact_url_userinfo(token);
    redact_known_token_prefixes(&after_url)
}

/// Replace `pass` in `scheme://user:pass@host` OR a long token-as-username in
/// `scheme://<token>@host` (e.g. GitHub PAT URL form `https://<pat>@github.com/x/y`).
fn redact_url_userinfo(token: &str) -> String {
    let Some(scheme_pos) = token.find("://") else {
        return token.to_string();
    };
    let authority_start = scheme_pos + 3;
    let rest = &token[authority_start..];
    // Authority ends at first `/`, `?`, `#`, whitespace, or closing quote
    let authority_len = rest
        .find(['/', '?', '#', '"', '\'', ' ', '\t'])
        .unwrap_or(rest.len());
    let authority = &rest[..authority_len];

    // Use rfind('@') so passwords containing '@' are still bounded correctly
    let Some(at_rel) = authority.rfind('@') else {
        return token.to_string();
    };
    let userinfo = &authority[..at_rel];
    if let Some(colon_rel) = userinfo.find(':') {
        let pass_start = authority_start + colon_rel + 1;
        let pass_end = authority_start + at_rel;
        if pass_start >= pass_end {
            return token.to_string();
        }
        let mut out = String::with_capacity(token.len());
        out.push_str(&token[..pass_start]);
        out.push_str("<REDACTED>");
        out.push_str(&token[pass_end..]);
        out
    } else if looks_like_bare_url_token(userinfo) {
        let mut out = String::with_capacity(token.len());
        out.push_str(&token[..authority_start]);
        out.push_str("<REDACTED>");
        out.push_str(&token[authority_start + at_rel..]);
        out
    } else {
        token.to_string()
    }
}

/// Heuristic for colon-less URL userinfo tokens (e.g. `https://<token>@github.com/org/repo`):
/// 16+ ASCII token chars containing at least one digit or mixed case, avoiding short or
/// plain lowercase usernames (`git`, `anonymous`, `readonly`).
fn looks_like_bare_url_token(userinfo: &str) -> bool {
    if userinfo.len() < 16 || userinfo == "<REDACTED>" {
        return false;
    }
    let has_digit = userinfo.bytes().any(|b| b.is_ascii_digit());
    let has_upper = userinfo.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = userinfo.bytes().any(|b| b.is_ascii_lowercase());
    let all_token = userinfo
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    all_token && (has_digit || (has_upper && has_lower))
}

/// Known high-specificity secret prefixes and their minimum total token length.
const KNOWN_SECRET_PREFIXES: &[(&str, usize)] = &[
    ("sk-ant-", 20),
    ("sk-proj-", 20),
    ("sk-", 24),
    ("github_pat_", 24),
    ("ghp_", 20),
    ("gho_", 20),
    ("ghu_", 20),
    ("ghs_", 20),
    ("ghr_", 20),
    ("xoxb-", 16),
    ("xoxp-", 16),
    ("xoxa-", 16),
    ("xoxr-", 16),
    ("xoxs-", 16),
    ("glpat-", 16),
    ("AIza", 32),
];

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

fn is_aws_access_key_at(s: &str) -> Option<usize> {
    if !(s.starts_with("AKIA") || s.starts_with("ASIA")) {
        return None;
    }
    if s.len() >= 20
        && s.as_bytes()[..20]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        // Ensure it isn't part of a longer identifier
        if s.len() == 20 || !is_token_char(s[20..].chars().next().unwrap_or(' ')) {
            return Some(20);
        }
    }
    None
}

fn is_jwt_at(s: &str) -> Option<usize> {
    if !s.starts_with("eyJ") {
        return None;
    }
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        .unwrap_or(s.len());
    let candidate = &s[..end];
    let mut parts = candidate.split('.');
    if let (Some(h), Some(p), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    {
        if h.len() >= 10 && p.len() >= 10 && sig.len() >= 10 {
            return Some(end);
        }
    }
    None
}

fn match_known_secret_at(s: &str) -> Option<usize> {
    if let Some(len) = is_aws_access_key_at(s) {
        return Some(len);
    }
    if let Some(len) = is_jwt_at(s) {
        return Some(len);
    }
    for &(prefix, min_len) in KNOWN_SECRET_PREFIXES {
        if s.starts_with(prefix) {
            let end = s
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
                .unwrap_or(s.len());
            if end >= min_len {
                return Some(end);
            }
        }
    }
    None
}

/// Scan `token` for known high-confidence secret shapes (bare, quoted, or after `=`/`:`).
fn redact_known_token_prefixes(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    let mut idx = 0;
    let bytes = token.as_bytes();
    while idx < token.len() {
        // Only start matching at a clean boundary (start of token or after delimiter)
        let at_boundary = idx == 0
            || matches!(
                bytes[idx - 1] as char,
                '"' | '\'' | '=' | ':' | ' ' | '\t' | ',' | '(' | '[' | '/'
            );
        if at_boundary {
            if let Some(match_len) = match_known_secret_at(&token[idx..]) {
                out.push_str("<REDACTED>");
                idx += match_len;
                continue;
            }
        }
        let ch = token[idx..].chars().next().unwrap();
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}

/// Tokenize a shell command into words, whitespace, and top-level control operators,
/// preserving exact original spacing and newlines.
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
            '\\' if !in_single => {
                current.push(ch);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '\'' if !in_double && !in_backtick => {
                in_single = !in_single;
                current.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                current.push(ch);
            }
            '`' if !in_single => {
                in_backtick = !in_backtick;
                current.push(ch);
            }
            '$' if !in_single => {
                current.push(ch);
                if chars.peek() == Some(&'(') {
                    subshell_depth += 1;
                    current.push(chars.next().unwrap());
                }
            }
            '(' if !in_single && !in_double => {
                subshell_depth += 1;
                current.push(ch);
            }
            ')' if !in_single && subshell_depth > 0 => {
                subshell_depth -= 1;
                current.push(ch);
            }
            ' ' | '\t' | '\n' | '\r' if top_level => {
                flush_word(&mut segments, &mut current);
                let mut ws = String::new();
                ws.push(ch);
                while matches!(chars.peek(), Some(' ' | '\t' | '\n' | '\r')) {
                    ws.push(chars.next().unwrap());
                }
                segments.push(Segment::Whitespace(ws));
            }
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
    fn sudo_wrapped_mysql_redacts_short_p() {
        assert_eq!(
            redact_command("sudo mysql -u root -ps3cr3t"),
            "sudo mysql -u root -p<REDACTED>"
        );
    }

    #[test]
    fn flag_equals_value() {
        assert_eq!(
            redact_command("curl --token=abc123 https://api.example.com"),
            "curl --token=<REDACTED> https://api.example.com"
        );
        assert_eq!(
            redact_command("gpg --passphrase=secret -d file.gpg"),
            "gpg --passphrase=<REDACTED> -d file.gpg"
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
        for cmd in [
            "cargo build --release",
            "mkdir -p /tmp/newdir",
            "find . -type f -print",
            "find / -perm 0777",
            "docker run -p 8080:80 nginx",
            "cp -pr src dst",
            "git log -p HEAD",
            "ssh -p 2222 user@host",
            "scp -P 2222 file user@host:/tmp",
            "xargs -P4 -I{} echo {}",
        ] {
            assert_eq!(redact_command(cmd), cmd, "should not corrupt: {cmd}");
        }
    }

    #[test]
    fn mixed_pipeline_scopes_short_p_per_step() {
        assert_eq!(
            redact_command("mkdir -p /tmp/out && mysql -u root -p s3cr3t -e 'SELECT 1'"),
            "mkdir -p /tmp/out && mysql -u root -p <REDACTED> -e 'SELECT 1'"
        );
    }

    // ── C2: URL userinfo, -u user:pass, sensitive headers, token prefixes ───

    #[test]
    fn url_userinfo_redacted() {
        assert_eq!(
            redact_command("ffmpeg -i rtsp://admin:hunter2@192.168.1.64:554/stream out.mp4"),
            "ffmpeg -i rtsp://admin:<REDACTED>@192.168.1.64:554/stream out.mp4"
        );
        assert_eq!(
            redact_command("git clone https://alice:s3cr3t@github.com/org/repo.git"),
            "git clone https://alice:<REDACTED>@github.com/org/repo.git"
        );
        assert_eq!(
            redact_command("psql postgres://user:p@ssword@db.internal:5432/app"),
            "psql postgres://user:<REDACTED>@db.internal:5432/app"
        );
        // No password in URL -> untouched
        assert_eq!(
            redact_command("git clone https://github.com/org/repo.git"),
            "git clone https://github.com/org/repo.git"
        );
    }

    #[test]
    fn userpass_flag_redacts_password_half_only() {
        assert_eq!(
            redact_command("curl -u admin:hunter2 https://api.example.com"),
            "curl -u admin:<REDACTED> https://api.example.com"
        );
        assert_eq!(
            redact_command(r#"curl --digest -u "admin:hunter2" https://cam.local"#),
            r#"curl --digest -u "admin:<REDACTED>" https://cam.local"#
        );
        assert_eq!(
            redact_command("curl --user=admin:hunter2 https://api.example.com"),
            "curl --user=admin:<REDACTED> https://api.example.com"
        );
        // Bare username without ':' is untouched
        assert_eq!(
            redact_command("mysql -u root -h localhost"),
            "mysql -u root -h localhost"
        );
    }

    #[test]
    fn sensitive_http_headers_redacted_benign_preserved() {
        assert_eq!(
            redact_command(
                r#"curl -H "Authorization: Bearer sk-ant-api03-secret1234567890" https://api.x"#
            ),
            r#"curl -H "Authorization: Bearer <REDACTED>" https://api.x"#
        );
        assert_eq!(
            redact_command(
                r#"curl -H "X-Api-Key: mysecretkey" -H "Content-Type: application/json" https://api.x"#
            ),
            r#"curl -H "X-Api-Key: <REDACTED>" -H "Content-Type: application/json" https://api.x"#
        );
        assert_eq!(
            redact_command(r#"curl --header="Cookie: session=xyz" https://api.x"#),
            r#"curl --header="Cookie: <REDACTED>" https://api.x"#
        );
    }

    #[test]
    fn known_token_prefixes_redacted_bare() {
        assert_eq!(
            redact_command("echo ghp_1234567890abcdefghij1234567890"),
            "echo <REDACTED>"
        );
        assert_eq!(
            redact_command("echo AKIAIOSFODNN7EXAMPLE"),
            "echo <REDACTED>"
        );
        assert_eq!(
            redact_command("echo sk-ant-api03-abcdefghijklmnopqrstuvwx"),
            "echo <REDACTED>"
        );
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert_eq!(redact_command(&format!("curl {jwt}")), "curl <REDACTED>");
    }

    // ── Whitespace, multiline, operators, UTF-8, subshells, backticks ────────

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
        assert_eq!(redact_command("cmd --password"), "cmd --password");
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

    #[test]
    fn concatenated_short_flag_plain_and_subshell() {
        assert_eq!(
            redact_command("mysql -u root -ps3cr3t -h localhost"),
            "mysql -u root -p<REDACTED> -h localhost"
        );
        assert_eq!(
            redact_command("mysql -p$(echo s3cr3t) -h localhost"),
            "mysql -p<REDACTED> -h localhost"
        );
    }

    #[test]
    fn multibyte_utf8_after_hyphen_does_not_panic() {
        assert_eq!(redact_command("echo -é"), "echo -é");
        assert_eq!(redact_command("echo -—test"), "echo -—test");
    }

    #[test]
    fn backslash_in_single_quotes_does_not_bypass_redaction() {
        assert_eq!(
            redact_command(r"echo 'foo\' --token secret123"),
            r"echo 'foo\' --token <REDACTED>"
        );
    }

    #[test]
    fn subshell_and_backtick_values() {
        assert_eq!(
            redact_command("curl --token $(cat /tmp/token) https://api.example.com"),
            "curl --token <REDACTED> https://api.example.com"
        );
        assert_eq!(
            redact_command("curl --token $(vault kv get -field=token secret/myapp) https://host"),
            "curl --token <REDACTED> https://host"
        );
        assert_eq!(
            redact_command(r#"curl --token "$(cat /tmp/token)" https://api.example.com"#),
            "curl --token <REDACTED> https://api.example.com"
        );
        assert_eq!(
            redact_command("curl --token `cat /tmp/token` https://api.example.com"),
            "curl --token <REDACTED> https://api.example.com"
        );
        assert_eq!(
            redact_command("mysql -p`cat /tmp/pass` -h localhost"),
            "mysql -p<REDACTED> -h localhost"
        );
        assert_eq!(
            redact_command("curl --token `echo \\`whoami\\`` https://host"),
            "curl --token <REDACTED> https://host"
        );
    }

    #[test]
    fn table_driven_redaction_matrix() {
        let cases: &[(&str, &str)] = &[
            (
                "env MYSQL_PWD=hunter mysql -u root",
                "env MYSQL_PWD=<REDACTED> mysql -u root",
            ),
            (
                "DEPLOY_KEY=xyz123 ./ship.sh",
                "DEPLOY_KEY=<REDACTED> ./ship.sh",
            ),
            ("PWD=/tmp/work cargo test", "PWD=/tmp/work cargo test"),
            ("OLDPWD=/tmp ls", "OLDPWD=/tmp ls"),
            (
                "git clone https://a1b2c3d4e5f6g7h8i9j0@github.com/org/repo.git",
                "git clone https://<REDACTED>@github.com/org/repo.git",
            ),
            (
                "git clone ssh://git@github.com/org/repo.git",
                "git clone ssh://git@github.com/org/repo.git",
            ),
            ("redis-cli -p s3cr3t ping", "redis-cli -p <REDACTED> ping"),
            (
                "7z a -ps3cr3t arch.7z file",
                "7z a -p<REDACTED> arch.7z file",
            ),
            ("tar -xzpf archive.tar.gz", "tar -xzpf archive.tar.gz"),
            ("nmap -Pn 10.0.0.1", "nmap -Pn 10.0.0.1"),
            (
                r#"curl -H "Proxy-Authorization: Basic dXNlcjpwYXNz" https://x"#,
                r#"curl -H "Proxy-Authorization: Basic <REDACTED>" https://x"#,
            ),
            (
                r#"curl -H "Accept: application/json" https://x"#,
                r#"curl -H "Accept: application/json" https://x"#,
            ),
            (
                "tool --refresh-token abc123",
                "tool --refresh-token <REDACTED>",
            ),
            ("tool --jwt=eyJfoo", "tool --jwt=<REDACTED>"),
            ("tool --credentials /tmp/c", "tool --credentials <REDACTED>"),
        ];
        for &(input, expected) in cases {
            assert_eq!(redact_command(input), expected, "input: {input}");
        }
    }
}
