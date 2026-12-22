use super::schema::{migrate, CURRENT_SCHEMA_VERSION};
use super::write::insert;
use super::*;
use crate::parse::parse_pipeline;
use crate::record::{CommandRecord, RecordInput};
use rusqlite::Connection;

fn mem() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    migrate(&mut conn).unwrap();
    conn
}

fn make_record(
    cmd: &str,
    ts: i64,
    exit_code: i64,
    gap_ms: i64,
    session: &str,
) -> CommandRecord {
    CommandRecord::from_input(RecordInput {
        command: cmd.to_string(),
        cwd: "/tmp".to_string(),
        exit_code,
        duration_ms: 10,
        gap_ms,
        started_at_ms: Some(ts * 1000),
        shell: "zsh".to_string(),
        user: "tester".to_string(),
        hostname: "host".to_string(),
        session_id: session.to_string(),
    })
}

fn mem_legacy_with_gap_ms() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA foreign_keys=ON;
         CREATE TABLE commands (
             id             INTEGER PRIMARY KEY AUTOINCREMENT,
             timestamp_unix INTEGER NOT NULL,
             timestamp_iso  TEXT    NOT NULL,
             command        TEXT    NOT NULL,
             cwd            TEXT    NOT NULL,
             exit_code      INTEGER NOT NULL DEFAULT 0,
             duration_ms    INTEGER NOT NULL DEFAULT 0,
             gap_ms         INTEGER NOT NULL DEFAULT 0,
             shell          TEXT    NOT NULL DEFAULT 'unknown',
             user           TEXT    NOT NULL DEFAULT '',
             hostname       TEXT    NOT NULL DEFAULT '',
             session_id     TEXT    NOT NULL DEFAULT ''
         );
         CREATE TABLE pipeline_steps (
             id           INTEGER PRIMARY KEY AUTOINCREMENT,
             command_id   INTEGER NOT NULL,
             step_index   INTEGER NOT NULL,
             tool         TEXT    NOT NULL,
             raw          TEXT    NOT NULL,
             connector    TEXT    NOT NULL DEFAULT ''
         );
         CREATE TABLE command_embeddings (
             command_id  INTEGER PRIMARY KEY,
             model       TEXT    NOT NULL,
             embedding   BLOB    NOT NULL
         );",
    )
    .unwrap();
    conn
}

#[test]
fn fresh_migrate_records_all_versions() {
    let conn = mem();
    let versions = schema_versions(&conn).unwrap();
    assert_eq!(versions.len(), CURRENT_SCHEMA_VERSION as usize);
    assert_eq!(versions.last().unwrap().0, CURRENT_SCHEMA_VERSION);
}

#[test]
fn migrate_is_idempotent() {
    let mut conn = mem();
    migrate(&mut conn).unwrap();
    let versions = schema_versions(&conn).unwrap();
    assert_eq!(versions.len(), CURRENT_SCHEMA_VERSION as usize);
}

#[test]
fn bootstrap_legacy_db_with_gap_ms() {
    let mut conn = mem_legacy_with_gap_ms();
    migrate(&mut conn).unwrap();
    let versions = schema_versions(&conn).unwrap();
    assert_eq!(versions.len(), CURRENT_SCHEMA_VERSION as usize);
}

#[test]
fn v4_migration_reparses_shell_keywords_out_of_pipeline_steps() {
    let mut conn = mem_legacy_with_gap_ms();
    conn.execute(
        "INSERT INTO commands (timestamp_unix, timestamp_iso, command, cwd)
         VALUES (100, '2026-03-26T00:00:00Z', 'for i in 1 2; do echo $i; done', '/tmp')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO pipeline_steps (command_id, step_index, tool, raw, connector)
         VALUES (1, 0, 'for', 'for i in 1 2', ';'), (1, 1, 'do', 'do echo $i', ';'), (1, 2, 'done', 'done', '')",
        [],
    )
    .unwrap();
    migrate(&mut conn).unwrap();
    let tools = top_tools(&conn, 10).unwrap();
    assert_eq!(tools, vec![("echo".to_string(), 1)]);
}

#[test]
fn gap_ms_column_present_after_fresh_migrate() {
    let conn = mem();
    let has_col: bool = conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('commands') WHERE name = 'gap_ms'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n > 0)
        .unwrap();
    assert!(has_col);
}

#[test]
fn insert_and_composable_query_filters() {
    let conn = mem();
    insert(&conn, &make_record("bad_cmd", 100, 1, 0, "sess-aaa")).unwrap();
    for i in 0..5 {
        insert(
            &conn,
            &make_record(&format!("ok_{i}"), 200 + i, 0, 1000, "sess-aaa"),
        )
        .unwrap();
    }
    insert(&conn, &make_record("other_fail", 300, 2, 0, "sess-bbb")).unwrap();

    let fails = query_commands(
        &conn,
        &CommandFilter {
            session_id: Some("sess-aaa"),
            failures_only: true,
            limit: Some(2),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(fails.len(), 1);
    assert_eq!(fails[0].command, "bad_cmd");

    let matched = query_commands(
        &conn,
        &CommandFilter {
            session_id: Some("sess-aaa"),
            since_unix: Some(202),
            pattern: Some("ok_"),
            limit: Some(10),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(matched.len(), 3);
    assert_eq!(matched[0].command, "ok_4");

    insert(&conn, &make_record("okX9", 250, 0, 0, "sess-aaa")).unwrap();
    let literal_underscore = query_commands(
        &conn,
        &CommandFilter {
            pattern: Some("ok_"),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(literal_underscore.iter().all(|r| r.command.contains("ok_")));
}

#[test]
fn resolve_session_id_unique_ambiguous_and_multibyte_safe() {
    let conn = mem();
    insert(&conn, &make_record("ls", 100, 0, 0, "abc11111-0000")).unwrap();
    insert(&conn, &make_record("pwd", 101, 0, 0, "abc22222-0000")).unwrap();
    insert(&conn, &make_record("ls", 102, 0, 0, "aa123456789あ1")).unwrap();
    insert(&conn, &make_record("ls", 103, 0, 0, "aa123456789あ2")).unwrap();

    assert_eq!(
        resolve_session_id(&conn, "abc1").unwrap().as_deref(),
        Some("abc11111-0000")
    );
    assert!(resolve_session_id(&conn, "abc").is_err());
    assert!(resolve_session_id(&conn, "aa").is_err());
    assert_eq!(resolve_session_id(&conn, "zzz").unwrap(), None);
    assert!(resolve_session_id(&conn, "").is_err());
    assert_eq!(resolve_session_id(&conn, "%").unwrap(), None);
}

#[test]
fn forget_prune_and_rescan_redaction() {
    let mut conn = mem();
    let leaked = "curl -u admin:hunter2 https://api.example.com";
    let id_leaked = insert_with_steps(
        &mut conn,
        &make_record(leaked, 100, 0, 0, "s1"),
        &parse_pipeline(leaked),
    )
    .unwrap();
    insert_embedding(&conn, id_leaked, "nomic", &[1.0, 0.0]).unwrap();
    insert(&conn, &make_record("old_cmd", 50, 0, 0, "s1")).unwrap();
    insert(&conn, &make_record("keep_cmd", 500, 0, 0, "s1")).unwrap();

    let dry_changes = rescan_redaction(&mut conn, true).unwrap();
    assert_eq!(dry_changes.len(), 1);
    assert_eq!(
        dry_changes[0].2,
        "curl -u admin:<REDACTED> https://api.example.com"
    );

    let applied = rescan_redaction(&mut conn, false).unwrap();
    assert_eq!(applied.len(), 1);
    assert!(get_all_embeddings(&conn, "nomic").unwrap().is_empty());
    assert!(rescan_redaction(&mut conn, true).unwrap().is_empty());

    assert_eq!(prune_before(&mut conn, 100, true).unwrap(), 1);
    assert_eq!(prune_before(&mut conn, 100, false).unwrap(), 1);
    assert_eq!(prune_before(&mut conn, 100, true).unwrap(), 0);

    assert_eq!(
        forget_matching(&mut conn, "api.example.com", true)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        forget_matching(&mut conn, "api.example.com", false)
            .unwrap()
            .len(),
        1
    );
    let remaining = query_commands(&conn, &CommandFilter::default()).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].command, "keep_cmd");
}

#[test]
fn failure_chains_pairs_immediate_next_in_same_session() {
    let conn = mem();
    insert(&conn, &make_record("cargo build", 100, 101, 0, "s1")).unwrap();
    insert(&conn, &make_record("other session", 101, 0, 0, "s2")).unwrap();
    insert(&conn, &make_record("vim src/main.rs", 102, 0, 2000, "s1")).unwrap();
    insert(&conn, &make_record("cargo test", 103, 1, 1000, "s1")).unwrap();

    let chains = failure_chains(&conn, 10).unwrap();
    assert_eq!(chains.len(), 1);
    assert_eq!(chains[0].0.command, "cargo build");
    assert_eq!(chains[0].1.command, "vim src/main.rs");
}

#[test]
fn gap_variance_excludes_zero_gaps() {
    let conn = mem();
    insert(&conn, &make_record("a", 100, 0, 0, "s1")).unwrap();
    insert(&conn, &make_record("b", 105, 0, 5000, "s1")).unwrap();
    insert(&conn, &make_record("c", 110, 0, 5000, "s1")).unwrap();

    let stats = session_raw_stats_exact(&conn, "s1").unwrap().unwrap();
    assert!((stats.mean_gap_ms - 5000.0).abs() < 1e-6);
    assert!(stats.gap_variance.abs() < 1e-6);
}

#[test]
fn top_pipelines_preserves_connectors_and_drops_trailing_empty_step() {
    let mut conn = mem();
    let cmd1 = "grep foo | sort && uniq";
    insert_with_steps(
        &mut conn,
        &make_record(cmd1, 100, 0, 0, "s1"),
        &parse_pipeline(cmd1),
    )
    .unwrap();
    let cmd2 = "ls | grep foo && FOO=bar";
    insert_with_steps(
        &mut conn,
        &make_record(cmd2, 101, 0, 0, "s1"),
        &parse_pipeline(cmd2),
    )
    .unwrap();

    let pipes = top_pipelines(&conn, 10).unwrap();
    let pats: Vec<&str> = pipes.iter().map(|(p, _)| p.as_str()).collect();
    assert!(pats.contains(&"grep | sort && uniq"));
    assert!(pats.contains(&"ls | grep"));
}

#[test]
fn tainted_step_rows_respects_limit_and_since() {
    let mut conn = mem();
    for (ts, cmd) in [
        (100, "curl --token <REDACTED> https://a"),
        (200, "curl --token <REDACTED> https://b"),
        (300, "curl --token <REDACTED> https://c"),
    ] {
        insert_with_steps(
            &mut conn,
            &make_record(cmd, ts, 0, 0, "s1"),
            &parse_pipeline(cmd),
        )
        .unwrap();
    }
    let rows = tainted_step_rows(&conn, Some(150), Some(1)).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].command_text.contains("https://c"));
}

#[test]
fn embeddings_are_scoped_by_model() {
    let conn = mem();
    let id1 = insert(&conn, &make_record("cargo test", 100, 0, 0, "s1")).unwrap();
    let id2 = insert(&conn, &make_record("git status", 101, 0, 0, "s1")).unwrap();
    insert_embedding(&conn, id1, "model-a", &[1.0, 0.0]).unwrap();
    insert_embedding(&conn, id2, "model-b", &[0.0, 1.0]).unwrap();

    let only_a = get_all_embeddings(&conn, "model-a").unwrap();
    assert_eq!(only_a.len(), 1);
    assert_eq!(only_a[0].command_id, id1);

    let pending_for_a = get_unembedded(&conn, "model-a", 0).unwrap();
    assert_eq!(pending_for_a.len(), 1);
    assert_eq!(pending_for_a[0].0, id2);
}

#[cfg(unix)]
#[test]
fn open_sets_restrictive_unix_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("tapeworm_perm_test_{}", uuid::Uuid::new_v4()));
    let db_file = dir.join("history.db");
    let _conn = open(Some(&db_file)).unwrap();
    let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    let file_mode = std::fs::metadata(&db_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(file_mode, 0o600);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn subsecond_timestamp_ms_orders_out_of_order_inserts_and_failure_chains() {
    let conn = mem();
    for (cmd, ms, exit) in [
        ("c3", 1_000_400, 0),
        ("c1", 1_000_100, 1),
        ("c2", 1_000_250, 0),
    ] {
        let r = CommandRecord::from_input(RecordInput {
            command: cmd.to_string(),
            cwd: "/tmp".to_string(),
            exit_code: exit,
            duration_ms: 5,
            gap_ms: 150,
            started_at_ms: Some(ms),
            shell: "zsh".to_string(),
            user: "t".to_string(),
            hostname: "h".to_string(),
            session_id: "burst-s".to_string(),
        });
        insert(&conn, &r).unwrap();
    }

    let ordered = query_commands(
        &conn,
        &CommandFilter {
            session_id: Some("burst-s"),
            ascending: true,
            ..Default::default()
        },
    )
    .unwrap();
    let names: Vec<&str> = ordered.iter().map(|r| r.command.as_str()).collect();
    assert_eq!(names, vec!["c1", "c2", "c3"]);

    let chains = failure_chains(&conn, 10).unwrap();
    assert_eq!(chains.len(), 1);
    assert_eq!(chains[0].0.command, "c1");
    assert_eq!(chains[0].1.command, "c2");
}

#[test]
fn backup_into_creates_valid_copy() {
    let dir = std::env::temp_dir().join(format!("tapeworm_bak_test_{}", uuid::Uuid::new_v4()));
    let db_file = dir.join("history.db");
    let bak_file = dir.join("history.bak.db");
    let conn = open(Some(&db_file)).unwrap();
    insert(&conn, &make_record("important_cmd", 100, 0, 0, "s1")).unwrap();
    backup_into(&conn, &bak_file).unwrap();
    assert!(bak_file.exists());
    let bak_conn = Connection::open(&bak_file).unwrap();
    assert_eq!(total_count(&bak_conn).unwrap(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

// ── New security & robustness tests ──────────────────────────────────────

#[test]
fn open_readonly_returns_none_for_missing_and_blocks_writes() {
    let dir = std::env::temp_dir().join(format!("tapeworm_ro_test_{}", uuid::Uuid::new_v4()));
    let db_file = dir.join("history.db");

    // Missing file -> Ok(None), must NOT create file or dir
    assert!(open_readonly(Some(&db_file)).unwrap().is_none());
    assert!(!db_file.exists());

    // Create DB and seed one row
    {
        let conn = open(Some(&db_file)).unwrap();
        insert(&conn, &make_record("echo ok", 100, 0, 0, "s1")).unwrap();
    }

    // Read-only handle can read, but MUST reject every write attempt
    let ro = open_readonly(Some(&db_file)).unwrap().unwrap();
    assert_eq!(total_count(&ro).unwrap(), 1);
    assert!(insert(&ro, &make_record("echo evil", 101, 0, 0, "s1")).is_err());
    assert!(ro.execute("DELETE FROM commands", []).is_err());
    assert!(ro.execute("DROP TABLE commands", []).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn chunked_in_queries_handle_over_thousand_ids_and_sessions() {
    let mut conn = mem();
    let mut ids = Vec::with_capacity(1100);
    let mut sids = Vec::with_capacity(1100);
    for i in 0..1100 {
        let sid = format!("sess-{i:04}");
        let id = insert_with_steps(
            &mut conn,
            &make_record("cargo test", 1000 + i as i64, 0, 0, &sid),
            &parse_pipeline("cargo test"),
        )
        .unwrap();
        ids.push(id);
        sids.push(sid);
    }

    let fetched = get_commands_by_ids(&conn, &ids).unwrap();
    assert_eq!(fetched.len(), 1100);

    let sid_refs: Vec<&str> = sids.iter().map(String::as_str).collect();
    let freq_map = session_tool_freqs(&conn, &sid_refs).unwrap();
    assert_eq!(freq_map.len(), 1100);
    assert_eq!(freq_map["sess-0000"]["cargo"], 1);
    assert_eq!(freq_map["sess-1099"]["cargo"], 1);
}

#[test]
fn stats_summary_handles_empty_db_and_corrupt_timestamps() {
    let conn = mem();

    // Empty DB must succeed with zeros
    let empty = stats_summary(&conn, &CommandFilter::default(), 10).unwrap();
    assert_eq!(empty.total, 0);
    assert_eq!(empty.avg_ms, 0.0);
    assert!(empty.hourly.is_empty());

    // Insert one normal row and one extreme/corrupt timestamp row where strftime('%H', ...) is NULL
    insert(&conn, &make_record("echo normal", 1_700_000_000, 0, 0, "s1")).unwrap();
    conn.execute(
        "INSERT INTO commands (timestamp_unix, timestamp_ms, timestamp_iso, command, cwd)
         VALUES (?1, ?1, 'corrupt', 'echo corrupt', '/tmp')",
        rusqlite::params![i64::MAX],
    )
    .unwrap();

    let summary = stats_summary(&conn, &CommandFilter::default(), 10).unwrap();
    assert_eq!(summary.total, 2);
    // Corrupt NULL hour row is skipped cleanly instead of failing deserialization
    assert_eq!(summary.hourly.len(), 1);
}

#[test]
fn usize_max_limit_clamps_safely_without_wrapping_negative() {
    let conn = mem();
    insert(&conn, &make_record("echo a", 100, 0, 0, "s1")).unwrap();
    let rows = query_commands(
        &conn,
        &CommandFilter {
            limit: Some(usize::MAX),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(limit_to_i64(usize::MAX), i64::MAX);
}
