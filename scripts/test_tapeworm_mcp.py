"""
Tests for validation, formatting, output scrubbing, CLI arg parsing, and read-only
SQLite execution in tapeworm_mcp.py. Runs without the optional `mcp` runtime installed.
"""

import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from tapeworm_mcp import (
    DEFAULT_DB,
    MAX_ROWS,
    _SAFE_IDENT,
    _clamp_limit,
    _db_path,
    _execute_tool,
    _fmt_rows,
    _scrub_cell,
    _validate_select,
)


class TestValidateSelectAccepted:
    def test_simple_select(self):
        assert _validate_select("SELECT 1") is None

    def test_lowercase_select(self):
        assert _validate_select("select * from commands") is None

    def test_mixed_case_select(self):
        assert _validate_select("Select id From commands") is None

    def test_leading_whitespace_and_newline(self):
        assert _validate_select("   \nSELECT id FROM commands;") is None

    def test_leading_sql_comments(self):
        assert _validate_select("-- list commands\nSELECT id FROM commands") is None
        assert _validate_select("/* header */ SELECT id FROM commands") is None

    def test_with_cte(self):
        sql = "WITH cte AS (SELECT id FROM commands) SELECT * FROM cte"
        assert _validate_select(sql) is None

    def test_with_cte_lowercase(self):
        sql = "with cte as (select id from commands) select * from cte"
        assert _validate_select(sql) is None

    def test_select_with_limit_and_join(self):
        sql = (
            "SELECT c.id, p.tool "
            "FROM commands c "
            "JOIN pipeline_steps p ON p.command_id = c.id LIMIT 10"
        )
        assert _validate_select(sql) is None

    def test_forbidden_word_inside_string_literal(self):
        sql = "SELECT * FROM commands WHERE command LIKE '%DROP TABLE%'"
        assert _validate_select(sql) is None

    def test_multiple_forbidden_words_all_in_literals(self):
        sql = "SELECT * FROM commands WHERE command IN ('DROP TABLE foo', 'CREATE INDEX bar')"
        assert _validate_select(sql) is None

    def test_escaped_quote_inside_literal(self):
        sql = "SELECT * FROM commands WHERE user = 'O''Reilly'"
        assert _validate_select(sql) is None

    def test_comment_markers_inside_string_literal(self):
        sql = "SELECT * FROM commands WHERE command LIKE '%--flag%'"
        assert _validate_select(sql) is None

    def test_semicolon_in_string_literal_not_injection(self):
        sql = "SELECT * FROM commands WHERE command = 'echo hello; ls'"
        assert _validate_select(sql) is None


class TestValidateSelectRejected:
    def _assert_blocked(self, sql: str):
        result = _validate_select(sql)
        assert isinstance(result, str) and len(result) > 0, f"Expected rejection for: {sql!r}"

    def test_empty_and_non_select(self):
        for bad in ["", "   ", "-- only a comment", "commands", "EXPLAIN SELECT 1", "SELECTFOO 1"]:
            self._assert_blocked(bad)

    @pytest.mark.parametrize(
        "sql",
        [
            "PRAGMA journal_mode",
            "INSERT INTO commands VALUES (1,2,3)",
            "UPDATE commands SET command = 'x'",
            "DELETE FROM commands WHERE id = 1",
            "REPLACE INTO commands VALUES (1,2,3)",
            "DROP TABLE commands",
            "CREATE TABLE foo (id INTEGER)",
            "ALTER TABLE commands ADD COLUMN foo TEXT",
            "ATTACH DATABASE 'other.db' AS other",
            "DETACH other",
            "VACUUM",
            "REINDEX commands",
            "ANALYZE commands",
            "insert into commands values (1,2,3)",
            "dRoP TABLE commands",
        ],
    )
    def test_write_and_admin_keywords_blocked(self, sql):
        self._assert_blocked(sql)

    def test_stacked_statements_blocked(self):
        self._assert_blocked("SELECT 1; SELECT 2")
        self._assert_blocked("SELECT 1; DROP TABLE commands")
        self._assert_blocked("SELECT * FROM commands; UPDATE commands SET command='x'")

    def test_quote_in_comment_cannot_hide_drop(self):
        sql = "SELECT 1 -- '\n; DROP TABLE commands -- '"
        self._assert_blocked(sql)


class TestSafeIdent:
    @pytest.mark.parametrize("name", ["commands", "pipeline_steps", "schema_versions", "_internal", "table1"])
    def test_valid(self, name):
        assert _SAFE_IDENT.match(name)

    @pytest.mark.parametrize("name", ["1commands", "commands; DROP TABLE x", "../../etc/passwd", "foo bar", "foo.bar", ""])
    def test_invalid(self, name):
        assert not _SAFE_IDENT.match(name)


class TestHelpers:
    def test_db_path_default_and_flag(self):
        assert _db_path([]) == DEFAULT_DB
        assert _db_path(["--db", "/tmp/custom.db"]) == Path("/tmp/custom.db")

    def test_db_path_trailing_flag_does_not_crash_with_index_error(self):
        with pytest.raises(SystemExit):
            _db_path(["--db"])

    def test_clamp_limit(self):
        assert _clamp_limit(-1) == 1
        assert _clamp_limit(0) == 1
        assert _clamp_limit(50) == 50
        assert _clamp_limit(9999) == 200
        assert _clamp_limit("bad") == 20

    def test_fmt_rows_and_truncation_note(self):
        assert _fmt_rows([], []) == "(no rows)"
        out = _fmt_rows([("id",), ("command",)], [(1, "ls -la"), (2, "git status")])
        assert "ls -la" in out
        assert "(2 rows)" in out
        assert "truncated" not in out

        trunc = _fmt_rows([("id",)], [(1,)], truncated=True)
        assert f"truncated at {MAX_ROWS}" in trunc

    @pytest.mark.parametrize(
        "raw,must_not_contain,must_contain",
        [
            ("rtsp://admin:hunter2@192.168.1.64:554/stream", "hunter2", "admin:<REDACTED>@"),
            ('curl -u "admin:hunter2" https://api.x', "hunter2", "admin:<REDACTED>"),
            ('curl -H "Authorization: Bearer mysecret" https://api.x', "mysecret", "Bearer <REDACTED>"),
            ("echo ghp_1234567890abcdefghij1234567890", "ghp_", "<REDACTED>"),
            ("mysql -u root -ps3cr3t -h localhost", "s3cr3t", "-p<REDACTED>"),
            ("mysql -u root -p s3cr3t -h localhost", "s3cr3t", "-p <REDACTED>"),
            ("env MYSQL_PWD=hunter mysql -u root", "hunter", "MYSQL_PWD=<REDACTED>"),
            ("DEPLOY_KEY=xyz123 ./ship.sh", "xyz123", "DEPLOY_KEY=<REDACTED>"),
        ],
    )
    def test_scrub_cell_redacts_legacy_plaintext_secrets(self, raw, must_not_contain, must_contain):
        scrubbed = _scrub_cell(raw)
        assert must_not_contain not in scrubbed
        assert must_contain in scrubbed

    @pytest.mark.parametrize(
        "benign",
        [
            "cargo build --release",
            "mkdir -p /tmp/newdir",
            "find . -type f -print",
            "docker run -p 8080:80 nginx",
            "ssh -p 2222 user@host",
        ],
    )
    def test_scrub_cell_preserves_benign_commands(self, benign):
        assert _scrub_cell(benign) == benign


@pytest.fixture
def sample_db(tmp_path: Path) -> Path:
    db_file = tmp_path / "history#test.db"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE commands (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp_iso TEXT NOT NULL,
            exit_code INTEGER NOT NULL,
            duration_ms INTEGER NOT NULL,
            cwd TEXT NOT NULL,
            command TEXT NOT NULL
        );
        INSERT INTO commands (timestamp_iso, exit_code, duration_ms, cwd, command)
        VALUES
            ('2026-03-26T10:00:00Z', 0, 12, '/tmp', 'ls -la'),
            ('2026-03-26T10:01:00Z', 1, 45, '/tmp', 'cargo build'),
            ('2026-03-26T10:02:00Z', 0, 30, '/tmp', 'curl -u admin:legacysecret https://cam.local');
        """
    )
    conn.commit()
    conn.close()
    return db_file


class TestExecuteTool:
    def test_missing_db_returns_error(self, tmp_path: Path):
        out = _execute_tool(tmp_path / "missing.db", "list_tables", {})
        assert out.startswith("ERROR:")

    def test_list_tables_excludes_sqlite_internal(self, sample_db: Path):
        out = _execute_tool(sample_db, "list_tables", {})
        assert "commands" in out
        assert "3 rows" in out
        assert "sqlite_sequence" not in out

    def test_describe_table_valid_and_invalid(self, sample_db: Path):
        out = _execute_tool(sample_db, "describe_table", {"table": "commands"})
        assert "timestamp_iso" in out
        assert _execute_tool(sample_db, "describe_table", {"table": "no_such"}).startswith("ERROR:")
        assert _execute_tool(sample_db, "describe_table", {"table": "a; DROP TABLE commands"}).startswith("ERROR:")

    def test_query_with_trailing_comment_and_params(self, sample_db: Path):
        out = _execute_tool(
            sample_db,
            "query",
            {"sql": "SELECT command FROM commands WHERE exit_code = ? -- filter", "params": [1]},
        )
        assert "cargo build" in out
        assert "(1 rows)" in out

    def test_legacy_secret_scrubbed_on_output(self, sample_db: Path):
        out = _execute_tool(sample_db, "recent_commands", {"limit": 5})
        assert "legacysecret" not in out
        assert "admin:<REDACTED>" in out

    def test_query_bad_bind_params_handled_gracefully(self, sample_db: Path):
        out = _execute_tool(
            sample_db,
            "query",
            {"sql": "SELECT * FROM commands WHERE id = ?", "params": [1, 2, 3]},
        )
        assert out.startswith("SQL ERROR:")

    def test_recent_and_failed_commands_clamp_negative_limit(self, sample_db: Path):
        recent = _execute_tool(sample_db, "recent_commands", {"limit": -1})
        assert "(1 rows)" in recent
        failed = _execute_tool(sample_db, "failed_commands", {"limit": 10})
        assert "cargo build" in failed
        assert "(1 rows)" in failed
