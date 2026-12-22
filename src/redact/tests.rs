use super::redact_command;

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
        "psql -U postgres -d app",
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

// ── URL userinfo, -u user:pass, sensitive headers, token prefixes ────────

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
    assert_eq!(
        redact_command("cmd --password & ls -la"),
        "cmd --password & ls -la"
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

// ── Adversarial bypass & UTF-8 safety tests ──────────────────────────────

#[test]
fn adversarial_quoted_and_multiline_env_assignments() {
    assert_eq!(
        redact_command(r#"export API_KEY="my secret value""#),
        "export API_KEY=<REDACTED>"
    );
    assert_eq!(
        redact_command(r#"export "API_KEY=secret123""#),
        r#"export "API_KEY=<REDACTED>""#
    );
    assert_eq!(
        redact_command("export 'DB_PASS=hunter2'"),
        "export 'DB_PASS=<REDACTED>'"
    );
    // Benign quoted PWD must NOT be falsely redacted
    assert_eq!(redact_command(r#"export "PWD=/tmp""#), r#"export "PWD=/tmp""#);
    // Multiline quoted secret value
    assert_eq!(
        redact_command("export PRIVATE_KEY='line1\nline2\nline3'\necho done"),
        "export PRIVATE_KEY=<REDACTED>\necho done"
    );
}

#[test]
fn adversarial_embedded_subshells_and_process_substitution() {
    assert_eq!(
        redact_command("echo $(curl --token mysecret https://api.example.com)"),
        "echo $(curl --token <REDACTED> https://api.example.com)"
    );
    assert_eq!(
        redact_command("(mysql -u root -p s3cr3t -e 'SELECT 1')"),
        "(mysql -u root -p <REDACTED> -e 'SELECT 1')"
    );
    assert_eq!(
        redact_command("OUT=$(mysql -p s3cr3t -e 'select 1')"),
        "OUT=$(mysql -p <REDACTED> -e 'select 1')"
    );
    assert_eq!(
        redact_command("OUT=`curl --token mysecret https://api.example.com`"),
        "OUT=`curl --token <REDACTED> https://api.example.com`"
    );
    assert_eq!(
        redact_command("diff <(curl --token sec1 https://a) <(curl --token sec2 https://b)"),
        "diff <(curl --token <REDACTED> https://a) <(curl --token <REDACTED> https://b)"
    );
    assert_eq!(
        redact_command(r#"bash -c "curl --token mysecret https://api.example.com""#),
        r#"bash -c "curl --token <REDACTED> https://api.example.com""#
    );
    assert_eq!(
        redact_command("sh -c 'API_KEY=supersecret ./run.sh'"),
        "sh -c 'API_KEY=<REDACTED> ./run.sh'"
    );
}

#[test]
fn adversarial_quote_desync_inside_subshell() {
    assert_eq!(
        redact_command(r#"curl --token $(echo "a)" && echo secret) https://api.example.com"#),
        "curl --token <REDACTED> https://api.example.com"
    );
    assert_eq!(
        redact_command(r#"echo "$(echo 'a"b')" --password leakme"#),
        r#"echo "$(echo 'a"b')" --password <REDACTED>"#
    );
}

#[test]
fn adversarial_background_and_pipe_stderr_step_boundaries() {
    assert_eq!(
        redact_command("mkdir -p /tmp/a & mysql -u root -p s3cr3t"),
        "mkdir -p /tmp/a & mysql -u root -p <REDACTED>"
    );
    assert_eq!(
        redact_command("mkdir -p /tmp/a |& mysql -u root -p s3cr3t"),
        "mkdir -p /tmp/a |& mysql -u root -p <REDACTED>"
    );
}

#[test]
fn adversarial_concatenated_headers_proxy_and_multiple_urls() {
    assert_eq!(
        redact_command(r#"curl -H"Authorization: Bearer tok123" https://api.x"#),
        r#"curl -H"Authorization: Bearer <REDACTED>" https://api.x"#
    );
    assert_eq!(
        redact_command(r#"http GET https://api.x "Authorization: Bearer tok123""#),
        r#"http GET https://api.x "Authorization: Bearer <REDACTED>""#
    );
    assert_eq!(
        redact_command("curl --proxy-user alice:pw123 https://api.x"),
        "curl --proxy-user alice:<REDACTED> https://api.x"
    );
    assert_eq!(
        redact_command("curl -Ualice:pw123 https://api.x"),
        "curl -Ualice:<REDACTED> https://api.x"
    );
    assert_eq!(
        redact_command(r#"echo "https://u:p1@a.example https://u:p2@b.example""#),
        r#"echo "https://u:<REDACTED>@a.example https://u:<REDACTED>@b.example""#
    );
}

#[test]
fn adversarial_url_query_param_secrets() {
    assert_eq!(
        redact_command("curl 'https://api.example.com/v1?foo=1&api_key=mysecret&bar=2'"),
        "curl 'https://api.example.com/v1?foo=1&api_key=<REDACTED>&bar=2'"
    );
    assert_eq!(
        redact_command("curl https://api.example.com/?access_token=abc123#frag"),
        "curl https://api.example.com/?access_token=<REDACTED>#frag"
    );
}

#[test]
fn adversarial_multibyte_utf8_commands_never_panic() {
    assert_eq!(
        redact_command("curl --token 日本語パスワード https://例え.jp/路径?api_key=秘密鍵"),
        "curl --token <REDACTED> https://例え.jp/路径?api_key=<REDACTED>"
    );
    assert_eq!(
        redact_command("echo 🚀🔑 ghp_1234567890abcdefghij1234567890 日本語"),
        "echo 🚀🔑 <REDACTED> 日本語"
    );
    assert_eq!(
        redact_command("mysql -u 管理者 -p秘密パス -h ホスト"),
        "mysql -u 管理者 -p<REDACTED> -h ホスト"
    );
    assert_eq!(
        redact_command(r#"curl -H "Authorization: Bearer 秘密トークン" https://例え.jp"#),
        r#"curl -H "Authorization: Bearer <REDACTED>" https://例え.jp"#
    );
    assert_eq!(
        redact_command("curl -u ユーザー:パスワード https://例え.jp"),
        "curl -u ユーザー:<REDACTED> https://例え.jp"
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
        ("echo npm_1234567890abcdefghijklmnop", "echo <REDACTED>"),
        (
            concat!("echo sk_", "live_", "1234567890abcdefghijklmnop"),
            "echo <REDACTED>",
        ),
    ];
    for &(input, expected) in cases {
        assert_eq!(redact_command(input), expected, "input: {input}");
    }
}

// ── Red-team adversarial bypass & DoS regression tests ───────────────────

#[test]
fn redteam_nested_command_sub_inside_double_quotes_with_mixed_quotes() {
    let cmd = r#"echo "$(printf '%s' "$(curl --token supersecret 'x"y' https://api.x)")""#;
    let out = redact_command(cmd);
    assert!(!out.contains("supersecret"), "leaked secret: {out}");
    assert!(out.contains("--token <REDACTED>"), "output: {out}");

    let cmd2 = r#"echo "$(echo "$(curl --token mysecret "a)" https://api.x)")""#;
    let out2 = redact_command(cmd2);
    assert!(!out2.contains("mysecret"), "leaked secret: {out2}");
    assert!(out2.contains("--token <REDACTED>"), "output: {out2}");
}

#[test]
fn redteam_depth_bomb_and_unclosed_paren_dos() {
    // 50 nested parens must NOT bypass MAX_RECURSION_DEPTH and must NOT blow the stack.
    let open = "(".repeat(50);
    let close = ")".repeat(50);
    let deep = format!("{open}curl --token deepsecret https://api.x{close}");
    let out = redact_command(&deep);
    assert!(!out.contains("deepsecret"), "depth bomb bypassed redaction: {out}");
    assert!(out.contains("--token <REDACTED>"));

    // 20,000 unclosed `$(` must finish in linear time (not O(N^2) hang) and never panic.
    let unclosed = format!("echo {} --token bombsecret", "$(".repeat(20_000));
    let out_unclosed = redact_command(&unclosed);
    assert_eq!(out_unclosed.len(), unclosed.len()); // unclosed $( eats rest as one word; must not hang/panic

    // 20,000 unclosed backticks must finish in linear time and never panic.
    let bt_bomb = "`".repeat(20_000);
    let _ = redact_command(&bt_bomb);
}

#[test]
fn redteam_ansi_escapes_and_utf8_boundaries() {
    // ANSI SGR color around env var, flag, and known token prefix.
    let ansi_env = "\x1b[31mAPI_KEY=secretval\x1b[0m ./deploy.sh";
    assert_eq!(
        redact_command(ansi_env),
        "\x1b[31mAPI_KEY=<REDACTED>\x1b[0m ./deploy.sh"
    );

    let ansi_flag = "curl \x1b[1m--token\x1b[0m secretval https://api.x";
    assert_eq!(
        redact_command(ansi_flag),
        "curl \x1b[1m--token\x1b[0m <REDACTED> https://api.x"
    );

    let ansi_prefix = "echo \x1b[32mghp_1234567890abcdefghij1234567890\x1b[0m";
    assert_eq!(redact_command(ansi_prefix), "echo \x1b[32m<REDACTED>\x1b[0m");

    // Non-ASCII UTF-8 immediately adjacent to known secret prefix (emoji / CJK fullwidth colon).
    let emoji_adj = "echo 🔑ghp_1234567890abcdefghij1234567890";
    assert_eq!(redact_command(emoji_adj), "echo 🔑<REDACTED>");

    let cjk_adj = "echo トークン：sk-ant-api03-abcdefghijklmnopqrstuvwx";
    assert_eq!(redact_command(cjk_adj), "echo トークン：<REDACTED>");
}

#[test]
fn redteam_env_wrappers_curl_clusters_psql_and_crlf() {
    // env -S split-string wrapper
    assert_eq!(
        redact_command(r#"env -S "FOO=1 API_KEY=secretval mysql -p hunter2""#),
        r#"env -S "FOO=1 API_KEY=<REDACTED> mysql -p <REDACTED>""#
    );
    assert_eq!(
        redact_command("env API_KEY=secretval ./run.sh"),
        "env API_KEY=<REDACTED> ./run.sh"
    );

    // Backslash alias-bypass and quoted command name with -p
    assert_eq!(
        redact_command(r"\mysql -u root -p hunter2"),
        r"\mysql -u root -p <REDACTED>"
    );
    assert_eq!(
        redact_command(r#""mysql" -u root -phunter2"#),
        r#""mysql" -u root -p<REDACTED>"#
    );

    // Curl combined short flags (-su, -sH)
    assert_eq!(
        redact_command("curl -su admin:hunter2 https://api.x"),
        "curl -su admin:<REDACTED> https://api.x"
    );
    assert_eq!(
        redact_command(r#"curl -sH "X-Api-Key: secret123" https://api.x"#),
        r#"curl -sH "X-Api-Key: <REDACTED>" https://api.x"#
    );

    // psql URL with BOTH userinfo password AND query password, plus conninfo string
    assert_eq!(
        redact_command("psql postgres://user:pass1@host/db?password=pass2"),
        "psql postgres://user:<REDACTED>@host/db?password=<REDACTED>"
    );
    assert_eq!(
        redact_command(r#"psql "host=db.internal user=admin password=connsecret sslmode=require""#),
        r#"psql "host=db.internal user=admin password=<REDACTED> sslmode=require""#
    );

    // Comma-separated and nested query URLs
    assert_eq!(
        redact_command("echo https://a.com?x=1,https://b.com?api_key=leakme"),
        "echo https://a.com?x=1,https://b.com?api_key=<REDACTED>"
    );
    assert_eq!(
        redact_command("curl 'https://a.com?next=https://b.com?token=nestedsecret'"),
        "curl 'https://a.com?next=https://b.com?token=<REDACTED>'"
    );

    // Windows CRLF line endings
    assert_eq!(
        redact_command("mkdir -p /tmp/a\r\nmysql -p hunter2 -e 'SELECT 1'"),
        "mkdir -p /tmp/a\r\nmysql -p <REDACTED> -e 'SELECT 1'"
    );

    // Backslash-escaped spaces in unquoted header
    let escaped_hdr = redact_command(r"curl -H Authorization:\ Basic\ dXNlcjpwYXNz https://api.x");
    assert!(!escaped_hdr.contains("dXNlcjpwYXNz"), "leaked: {escaped_hdr}");
}
