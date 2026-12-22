//! Secret-shape classifiers and inline credential scrubbers (flags, env vars,
//! HTTP headers, URL userinfo/query params, and known token prefixes).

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
    "--access-token",
    "--api-token",
    "--jwt",
    "--credential",
    "--credentials",
    "--api-key",
    "--apikey",
    "--auth",
    "--auth-token",
    "--bearer",
    "--oauth2-bearer",
    "--private-key",
    "--signing-key",
    "--signing-secret",
    "--webhook-secret",
    "--master-key",
    "--encryption-key",
    "--access-key",
    "--access-key-id",
    "--client-secret",
    "--client-key",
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

/// Shell interpreters whose `-c` argument is itself a shell command string.
const SHELL_INTERPRETERS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "ash", "fish"];

/// Flags that carry `user:pass` credentials (only the `:pass` half is redacted).
const USERPASS_FLAGS: &[&str] = &["-u", "-U", "--user", "--userinfo", "--proxy-user"];

/// HTTP header names (lowercased) whose values carry credentials.
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-secret-key",
    "cookie",
    "set-cookie",
];

/// Substrings that, when found in the KEY part of a KEY=VALUE token, mark the
/// VALUE for redaction.
const SECRET_ENV_SUBSTRINGS: &[&str] = &[
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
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

/// Sensitive URL query parameter names (matched case-insensitively).
const SENSITIVE_QUERY_PARAMS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "sig",
    "signature",
    "x-amz-signature",
    "x-amz-security-token",
    "x-amz-credential",
];

/// Known high-specificity secret prefixes and their minimum total token length.
const KNOWN_SECRET_PREFIXES: &[(&str, usize)] = &[
    ("sk-ant-", 20),
    ("sk-proj-", 20),
    ("sk_live_", 20),
    ("rk_live_", 20),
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
    ("npm_", 20),
    ("pypi-", 20),
    ("hf_", 20),
    ("AIza", 32),
];

pub(super) fn is_secret_long_flag(s: &str) -> bool {
    if !s.starts_with("--") {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    SECRET_LONG_FLAGS.iter().any(|f| *f == lower)
}

pub(super) fn is_userpass_flag(s: &str) -> bool {
    if s.starts_with("--") {
        let lower = s.to_ascii_lowercase();
        USERPASS_FLAGS.iter().any(|f| *f == lower)
    } else {
        s == "-u" || s == "-U"
    }
}

pub(super) fn is_header_flag(s: &str) -> bool {
    if s.starts_with("--") {
        s.eq_ignore_ascii_case("--header")
    } else {
        s == "-H"
    }
}

pub(super) fn is_valid_env_ident(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(super) fn is_secret_env_name(name: &str) -> bool {
    if !is_valid_env_ident(name) {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    if upper == "PWD" || upper == "OLDPWD" {
        return false;
    }
    SECRET_ENV_SUBSTRINGS.iter().any(|s| upper.contains(s))
        || upper == "PASS"
        || upper.ends_with("_PASS")
        || upper.ends_with("_PWD")
        || upper == "PGPWD"
        || upper.ends_with("_KEY")
}

pub(super) fn tool_uses_short_p_for_password(tool: &str) -> bool {
    SHORT_P_PASSWORD_TOOLS.contains(&tool)
}

pub(super) fn is_shell_interpreter(tool: &str) -> bool {
    SHELL_INTERPRETERS.contains(&tool)
}

/// Strip matching outer single or double quotes, returning `(quote_char, inner)`.
pub(super) fn unwrap_quotes(s: &str) -> (Option<char>, &str) {
    if s.len() >= 2 {
        let bytes = s.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' || first == b'\'') && first == last {
            return (Some(first as char), &s[1..s.len() - 1]);
        }
    }
    (None, s)
}

pub(super) fn wrap_quotes(q: Option<char>, inner: &str) -> String {
    match q {
        Some(ch) => format!("{ch}{inner}{ch}"),
        None => inner.to_string(),
    }
}

/// For `-u user:pass` / `-u "admin:hunter2"`, redact only the password half after `:`.
/// Leaves bare usernames (e.g. `mysql -u root`, `psql -U postgres`) untouched.
pub(super) fn redact_userpass_value(token: &str) -> String {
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
pub(super) fn redact_header_value(token: &str) -> String {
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

/// Strip leading and trailing ANSI CSI escape sequences (e.g. `\x1b[31m...\x1b[0m`)
/// so SGR color codes cannot disguise flags or `ENV=value` tokens.
pub(super) fn split_ansi_affixes(s: &str) -> (&str, &str, &str) {
    let bytes = s.as_bytes();
    let mut start = 0;
    while let Some(len) = ansi_csi_len(&bytes[start..]) {
        start += len;
    }

    // Walk forward from `start` to find the start of any trailing contiguous ANSI CSI run.
    let mut end = s.len();
    let mut scan = start;
    let mut trail_start: Option<usize> = None;
    while scan < s.len() {
        if let Some(len) = ansi_csi_len(&bytes[scan..]) {
            if trail_start.is_none() {
                trail_start = Some(scan);
            }
            scan += len;
        } else {
            trail_start = None;
            let Some(ch) = s[scan..].chars().next() else {
                break;
            };
            scan += ch.len_utf8();
        }
    }
    if let Some(ts) = trail_start {
        if scan == s.len() {
            end = ts;
        }
    }

    (&s[..start], &s[start..end], &s[end..])
}

/// If `bytes` begins with an ANSI CSI sequence (`\x1b[...<0x40..=0x7E>`), return its byte length.
pub(super) fn ansi_csi_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 3 || bytes[0] != 0x1b || bytes[1] != b'[' {
        return None;
    }
    let mut i = 2;
    while i < bytes.len() {
        let b = bytes[i];
        if (0x40..=0x7e).contains(&b) {
            return Some(i + 1);
        }
        if !(0x20..=0x3f).contains(&b) {
            return None;
        }
        i += 1;
    }
    None
}

/// Scrub inline credentials: standalone `Authorization`/`Proxy-Authorization` header args,
/// quoted key=value conninfo secrets (`password=...`), URL userinfo passwords
/// (`scheme://user:pass@host`), sensitive URL query params, and known secret token prefixes.
pub(super) fn redact_inline_secrets(token: &str) -> String {
    let after_header = redact_inline_auth_header(token);
    let after_kv = redact_inline_kv_secrets(&after_header);
    let after_url = redact_url_userinfo(&after_kv);
    let after_query = redact_url_query_params(&after_url);
    redact_known_token_prefixes(&after_query)
}

/// Catch inline `key=value` secret pairs inside a quoted connection string or multi-pair
/// argument (e.g. `psql "host=db user=admin password=secret"` or `"host=db;password=secret"`).
fn redact_inline_kv_secrets(token: &str) -> String {
    if !token.contains('=') {
        return token.to_string();
    }
    let (q, inner) = unwrap_quotes(token);
    // Only scan multi-pair strings containing whitespace or `;` (e.g. `psql "host=db password=..."`)
    // so single `KEY=val` tokens like `export "PWD=/tmp"` keep their normal outer handling.
    if !inner.contains([' ', '\t', ';']) {
        return token.to_string();
    }

    let mut out = String::with_capacity(inner.len());
    let mut idx = 0;
    let mut changed = false;

    while idx < inner.len() {
        let rest = &inner[idx..];
        let Some(ch) = rest.chars().next() else {
            break;
        };

        // Check boundary before a potential `KEY=VALUE` pair.
        let at_start = idx == 0
            || inner[..idx]
                .chars()
                .next_back()
                .is_some_and(|p| matches!(p, ' ' | '\t' | '\n' | '\r' | ';'));

        if at_start && (ch.is_ascii_alphabetic() || ch == '_') {
            let key_len = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            let after_key = &rest[key_len..];
            if let Some(val_rest) = after_key.strip_prefix('=') {
                let key = &rest[..key_len];
                let is_sensitive_kv = is_secret_env_name(key)
                    || key.eq_ignore_ascii_case("sslpassword")
                    || key.eq_ignore_ascii_case("pwd");
                if is_sensitive_kv && !val_rest.is_empty() {
                    // Determine value end (respecting single-quoted conninfo values like `password='a b'`).
                    let val_len = if let Some(first_q) =
                        val_rest.chars().next().filter(|&c| c == '\'' || c == '"')
                    {
                        let mut end = 1;
                        let mut iter = val_rest[1..].char_indices();
                        while let Some((off, vc)) = iter.next() {
                            if vc == '\\' {
                                iter.next();
                            } else if vc == first_q {
                                end = 1 + off + 1;
                                break;
                            }
                            end = 1 + off + vc.len_utf8();
                        }
                        end
                    } else {
                        val_rest
                            .find([' ', '\t', '\n', '\r', ';'])
                            .unwrap_or(val_rest.len())
                    };
                    let raw_val = &val_rest[..val_len];
                    if !raw_val.is_empty() && raw_val != "<REDACTED>" {
                        out.push_str(key);
                        out.push_str("=<REDACTED>");
                        idx += key_len + 1 + val_len;
                        changed = true;
                        continue;
                    }
                }
            }
        }

        out.push(ch);
        idx += ch.len_utf8();
    }

    if changed {
        wrap_quotes(q, &out)
    } else {
        token.to_string()
    }
}

/// Catch positional auth headers (e.g. HTTPie `http GET url "Authorization: Bearer tok"`).
fn redact_inline_auth_header(token: &str) -> String {
    let (q, inner) = unwrap_quotes(token);
    if let Some((name, val)) = inner.split_once(':') {
        let name_lower = name.trim().to_ascii_lowercase();
        if matches!(name_lower.as_str(), "authorization" | "proxy-authorization") {
            let trimmed_val = val.trim();
            if let Some((scheme, rest)) = trimmed_val.split_once(char::is_whitespace) {
                let scheme_lower = scheme.to_ascii_lowercase();
                if matches!(
                    scheme_lower.as_str(),
                    "bearer" | "basic" | "token" | "digest" | "apikey"
                ) && !rest.trim().is_empty()
                {
                    return wrap_quotes(q, &format!("{name}: {scheme} <REDACTED>"));
                }
            }
        }
    }
    token.to_string()
}

/// Replace `pass` in `scheme://user:pass@host` OR a long token-as-username in
/// `scheme://<token>@host` across every URL present in `token`.
fn redact_url_userinfo(token: &str) -> String {
    if !token.contains("://") {
        return token.to_string();
    }

    let mut out = String::with_capacity(token.len());
    let mut cursor = 0;

    while let Some(rel) = token[cursor..].find("://") {
        let scheme_pos = cursor + rel;
        let authority_start = scheme_pos + 3;
        let rest = &token[authority_start..];
        let authority_len = rest
            .find([
                '/', '?', '#', '"', '\'', ' ', '\t', '\n', '\r', ')', ']', '}', ',', ';', '<', '>',
            ])
            .unwrap_or(rest.len());
        let authority = &rest[..authority_len];
        let authority_end = authority_start + authority_len;

        // Use rfind('@') so passwords containing '@' are still bounded correctly.
        if let Some(at_rel) = authority.rfind('@') {
            let userinfo = &authority[..at_rel];
            if let Some(colon_rel) = userinfo.find(':') {
                let pass_start = authority_start + colon_rel + 1;
                let pass_end = authority_start + at_rel;
                if pass_start < pass_end {
                    out.push_str(&token[cursor..pass_start]);
                    out.push_str("<REDACTED>");
                    out.push_str(&token[pass_end..authority_end]);
                    cursor = authority_end;
                    continue;
                }
            } else if looks_like_bare_url_token(userinfo) {
                out.push_str(&token[cursor..authority_start]);
                out.push_str("<REDACTED>");
                out.push_str(&token[authority_start + at_rel..authority_end]);
                cursor = authority_end;
                continue;
            }
        }

        out.push_str(&token[cursor..authority_end]);
        cursor = authority_end;
    }

    out.push_str(&token[cursor..]);
    out
}

/// Scrub sensitive URL query parameters (`?api_key=...`, `&access_token=...`, etc.).
fn redact_url_query_params(token: &str) -> String {
    redact_url_query_params_depth(token, 0)
}

fn redact_url_query_params_depth(token: &str, depth: usize) -> String {
    if depth >= 4 || !token.contains("://") || !token.contains('?') {
        return token.to_string();
    }

    let mut out = String::with_capacity(token.len());
    let mut cursor = 0;

    while let Some(rel) = token[cursor..].find("://") {
        let url_start = cursor + rel;
        let after_scheme = &token[url_start + 3..];
        let url_rel_end = after_scheme
            .find(['"', '\'', ' ', '\t', '\n', '\r', ')', ']', '}', ',', ';'])
            .unwrap_or(after_scheme.len());
        let url_end = url_start + 3 + url_rel_end;
        let url = &token[url_start..url_end];

        out.push_str(&token[cursor..url_start]);

        if let Some(q_pos) = url.find('?') {
            let query_start = q_pos + 1;
            let frag_pos = url[query_start..]
                .find('#')
                .map(|o| query_start + o)
                .unwrap_or(url.len());

            out.push_str(&url[..query_start]);
            let query = &url[query_start..frag_pos];
            for (idx, pair) in query.split('&').enumerate() {
                if idx > 0 {
                    out.push('&');
                }
                if let Some((k, v)) = pair.split_once('=') {
                    let k_lower = k.to_ascii_lowercase();
                    if !v.is_empty()
                        && v != "<REDACTED>"
                        && SENSITIVE_QUERY_PARAMS.contains(&k_lower.as_str())
                    {
                        out.push_str(k);
                        out.push_str("=<REDACTED>");
                        continue;
                    }
                    // Handle embedded URLs passed as query parameter values (e.g. `?next=https://x?token=sec`).
                    if v.contains("://") && v.contains('?') {
                        out.push_str(k);
                        out.push('=');
                        out.push_str(&redact_url_query_params_depth(v, depth + 1));
                        continue;
                    }
                }
                out.push_str(pair);
            }
            out.push_str(&url[frag_pos..]);
        } else {
            out.push_str(url);
        }

        cursor = url_end;
    }

    out.push_str(&token[cursor..]);
    out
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
        // Ensure it isn't part of a longer identifier.
        // Byte 20 is guaranteed to be a char boundary because bytes[..20] are ASCII.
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

/// Scan `token` for known high-confidence secret shapes (bare, quoted, after ANSI escapes,
/// or after any non-token ASCII/UTF-8 delimiter such as emojis or fullwidth punctuation).
fn redact_known_token_prefixes(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    let mut idx = 0;
    let bytes = token.as_bytes();
    let mut after_ansi = false;

    while idx < token.len() {
        // Skip ANSI CSI escape sequences transparently and mark the following position as a boundary.
        if let Some(csi_len) = ansi_csi_len(&bytes[idx..]) {
            out.push_str(&token[idx..idx + csi_len]);
            idx += csi_len;
            after_ansi = true;
            continue;
        }

        let at_boundary = idx == 0
            || after_ansi
            || token[..idx]
                .chars()
                .next_back()
                .is_some_and(|prev| !(prev.is_ascii_alphanumeric() || matches!(prev, '_' | '-')));
        after_ansi = false;

        if at_boundary {
            if let Some(match_len) = match_known_secret_at(&token[idx..]) {
                out.push_str("<REDACTED>");
                idx += match_len;
                continue;
            }
        }
        let Some(ch) = token[idx..].chars().next() else {
            break;
        };
        out.push(ch);
        idx += ch.len_utf8();
    }
    out
}
