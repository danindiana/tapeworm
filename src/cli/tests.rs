use super::maintenance::forget_needs_confirmation;
use super::*;

#[test]
fn cli_accepts_hyphen_leading_cmd_in_record() {
    let cli = Cli::try_parse_from([
        "tapeworm", "record", "--cmd", "--help", "--cwd", "/tmp", "--exit", "-1",
    ])
    .unwrap();
    match cli.command {
        Commands::Record { cmd, exit, .. } => {
            assert_eq!(cmd, "--help");
            assert_eq!(exit, -1);
        }
        _ => panic!("expected Record"),
    }
}

#[test]
fn cli_rejects_invalid_shell_and_edge_type() {
    assert!(Cli::try_parse_from(["tapeworm", "init", "--shell", "fish"]).is_err());
    assert!(Cli::try_parse_from(["tapeworm", "graph", "--edge-type", "bogus"]).is_err());
}

#[test]
fn cli_accepts_global_db_path_and_remediation_commands() {
    let cli = Cli::try_parse_from([
        "tapeworm",
        "--db-path",
        "/tmp/test.db",
        "forget",
        "secret",
        "--dry-run",
        "--yes",
        "--backup",
        "/tmp/bak.db",
    ])
    .unwrap();
    assert_eq!(cli.db_path.unwrap(), PathBuf::from("/tmp/test.db"));
    assert!(matches!(
        cli.command,
        Commands::Forget {
            dry_run: true,
            yes: true,
            backup: Some(_),
            ..
        }
    ));
}

#[test]
fn forget_confirmation_threshold_guards_broad_deletes() {
    assert!(!forget_needs_confirmation(1, 100));
    assert!(!forget_needs_confirmation(10, 100)); // exactly 10%
    assert!(forget_needs_confirmation(11, 100)); // > 10%
    assert!(forget_needs_confirmation(6, 6)); // wipes whole small DB
    assert!(!forget_needs_confirmation(50, 10_000));
    assert!(forget_needs_confirmation(51, 10_000)); // > 50 rows
    assert!(forget_needs_confirmation(usize::MAX, usize::MAX)); // saturating_mul safe
}
