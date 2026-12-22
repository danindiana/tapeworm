//! End-to-end CLI integration tests exercising the compiled `tapeworm` binary.

use std::path::PathBuf;
use std::process::Command;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn db_path(&self) -> PathBuf {
        self.0.join("history.db")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tapeworm(db: &PathBuf) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tapeworm"));
    cmd.arg("--db-path").arg(db);
    cmd
}

#[test]
fn end_to_end_record_redaction_export_and_utf8() {
    let tmp = TempDir::new("tapeworm_e2e_redact");
    let db = tmp.db_path();

    let commands = [
        ("echo $(curl --token s3cr3t_tok https://api.example.com)", 0),
        (
            "curl 'https://api.example.com/v1?q=日本語&api_key=leak_me&ok=1'",
            0,
        ),
        ("export DB_PASS=\"hunter2\" && echo 🚀完了", 0),
        (
            "curl --token my_bearer_secret https://api.example.com | jq . > /tmp/out.json",
            0,
        ),
        ("cargo build", 101),
        ("cargo test", 0),
    ];

    for (idx, (cmd_text, exit)) in commands.iter().enumerate() {
        let status = tapeworm(&db)
            .args([
                "record",
                "--cmd",
                cmd_text,
                "--cwd",
                "/tmp/work",
                "--exit",
                &exit.to_string(),
                "--duration",
                "42",
                "--gap",
                "1200",
                "--started-at",
                &(1_700_000_000_000i64 + (idx as i64) * 500).to_string(),
                "--session",
                "sess-e2e-1234",
            ])
            .status()
            .expect("run tapeworm record");
        assert!(status.success(), "record failed for: {cmd_text}");
    }

    // Export JSON and verify all secrets were scrubbed and UTF-8 preserved
    let out = tapeworm(&db)
        .args(["export", "--format", "json"])
        .output()
        .expect("run export json");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).expect("valid utf8 json");
    assert!(!stdout.contains("s3cr3t_tok"), "secret leaked in JSON export");
    assert!(!stdout.contains("leak_me"), "query secret leaked in JSON export");
    assert!(!stdout.contains("hunter2"), "env secret leaked in JSON export");
    assert!(
        !stdout.contains("my_bearer_secret"),
        "bearer secret leaked in JSON export"
    );
    assert!(stdout.contains("<REDACTED>"));
    assert!(stdout.contains("日本語"));
    assert!(stdout.contains("🚀完了"));

    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON array");
    assert_eq!(parsed.as_array().unwrap().len(), commands.len());

    // Export CSV
    let csv_out = tapeworm(&db)
        .args(["export", "--format", "csv", "--session", "sess-e2e"])
        .output()
        .expect("run export csv");
    assert!(csv_out.status.success());
    let csv_text = String::from_utf8(csv_out.stdout).expect("valid utf8 csv");
    assert!(csv_text.starts_with("id,timestamp_unix,timestamp_ms,"));
    assert!(!csv_text.contains("hunter2"));

    // Analytical views must all succeed with exit code 0
    for args in [
        &["log", "--limit", "10"][..],
        &["search", "日本語"][..],
        &["stats"][..],
        &["tools"][..],
        &["pipes"][..],
        &["graph", "--min-weight", "1"][..],
        &["graph", "--min-weight", "1", "--dot"][..],
        &["taint"][..],
        &["session", "list"][..],
        &["session", "show", "sess-e2e"][..],
        &["session", "failures"][..],
        &["session", "archetype"][..],
        &["session", "archetype", "--explain", "sess-e2e"][..],
    ] {
        let res = tapeworm(&db).args(args).output().expect("run subcommand");
        assert!(
            res.status.success(),
            "subcommand {:?} failed: {}",
            args,
            String::from_utf8_lossy(&res.stderr)
        );
    }

    // Taint output must report RESPONSE-SINK for `curl --token <REDACTED> | jq . > /tmp/out.json`
    let taint_out = tapeworm(&db).arg("taint").output().expect("run taint");
    assert!(taint_out.status.success());
    let taint_text = String::from_utf8_lossy(&taint_out.stdout);
    assert!(taint_text.contains("RESPONSE-SINK"));
}

#[test]
fn forget_confirmation_guard_backup_and_vacuum() {
    let tmp = TempDir::new("tapeworm_e2e_forget");
    let db = tmp.db_path();
    let backup = tmp.0.join("backup.db");

    for i in 0..4 {
        let status = tapeworm(&db)
            .args([
                "record",
                "--cmd",
                &format!("echo match_me_{i}"),
                "--cwd",
                "/tmp",
                "--session",
                "s1",
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }

    // Broad delete (4/4 = 100%) without --yes must fail with non-zero exit code
    let refused = tapeworm(&db)
        .args(["forget", "match_me_"])
        .output()
        .unwrap();
    assert!(!refused.status.success());

    // With --yes and --backup, must succeed and write backup
    let ok = tapeworm(&db)
        .args([
            "forget",
            "match_me_",
            "--yes",
            "--backup",
            backup.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ok.status.success());
    assert!(backup.exists());

    // Vacuum succeeds cleanly
    let vac = tapeworm(&db).arg("vacuum").output().unwrap();
    assert!(vac.status.success());
}

#[test]
fn config_validate_does_not_create_missing_database() {
    let tmp = TempDir::new("tapeworm_e2e_ro");
    let missing_db = tmp.0.join("nested").join("does_not_exist.db");

    let out = tapeworm(&missing_db)
        .args(["config", "validate"])
        .output()
        .expect("run config validate");
    assert!(out.status.success());
    assert!(
        !missing_db.exists(),
        "config validate must open DB read-only and never create missing DB"
    );
}
