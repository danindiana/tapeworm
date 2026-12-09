#!/usr/bin/env python3
"""
Read-only MCP server for the tapeworm history database.

Opens the SQLite DB in read-only URI mode, enforces single-statement SELECT-only
queries, and applies a defence-in-depth credential scrubber on returned cell values
so legacy unredacted secrets are not leaked to LLM providers.

Usage (after `pip install -r scripts/requirements.txt`):
    python tapeworm_mcp.py [--db PATH]

Add to Claude Code:
    claude mcp add tapeworm-history --transport stdio -- \\
        python /absolute/path/to/scripts/tapeworm_mcp.py
"""

from __future__ import annotations

import argparse
import asyncio
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

DEFAULT_DB = Path.home() / ".local" / "share" / "tapeworm" / "history.db"
MAX_ROWS = 500  # hard cap — prevent accidental full-table dumps

# ---------------------------------------------------------------------------
# DB & validation helpers
# ---------------------------------------------------------------------------


def _db_path(argv: list[str] | None = None) -> Path:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    args, _ = parser.parse_known_args(sys.argv[1:] if argv is None else argv)
    return args.db


def _connect(path: Path | None = None) -> sqlite3.Connection:
    db = _db_path() if path is None else path
    if not db.exists():
        raise FileNotFoundError(f"tapeworm DB not found: {db}")
    quoted = quote(str(db.resolve()), safe="/:")
    uri = f"file:{quoted}?mode=ro"
    return sqlite3.connect(uri, uri=True, timeout=5.0, check_same_thread=False)


_SAFE_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_FORBIDDEN = re.compile(
    r"\b(INSERT|UPDATE|DELETE|REPLACE|DROP|CREATE|ALTER|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|ANALYZE)\b",
    re.IGNORECASE,
)

# Single-pass lexer matching (in priority order):
#   1. single-quoted string literals (with '' escapes)
#   2. -- line comments
#   3. /* ... */ block comments
_SQL_LEX = re.compile(
    r"(?P<str>'(?:[^']|'')*')"
    r"|(?P<line_comment>--[^\n]*)"
    r"|(?P<block_comment>/\*[\s\S]*?\*/)"
)

_SHORT_P_TOOLS = (
    r"(?:mysql|mysqldump|mysqladmin|psql|mongo|mongosh|redis-cli|"
    r"smbclient|7z|7za|7zr|zip|unzip|rdesktop|xfreerdp|curlftpfs|sshpass)"
)
_SHORT_P_TOOL_RE = re.compile(rf"(?:^|[;&|]\s*)(?:sudo\s+)?(?:/\S*/)?{_SHORT_P_TOOLS}\b")
_SHORT_P_FLAG_RE = re.compile(r"(\s-p)(\s+[^\s'\";&|]+|[^\s'\";&|]+)")

# Defence-in-depth output scrubber for confidentiality (M2, N5): catches legacy
# unredacted credentials before cells are sent to an LLM client.
_SCRUB_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # URL userinfo: scheme://user:pass@host
    (re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@\"']+:)(?:[^/\s@\"']+)@"), r"\1<REDACTED>@"),
    # -u / --user user:pass
    (re.compile(r"((?:--user(?:info)?|-u)(?:=|\s+)['\"]?[^:\s\"']+:)[^'\"\s]+"), r"\1<REDACTED>"),
    # Sensitive env vars (MYSQL_PWD, *_KEY, *_SECRET, *_TOKEN, *_PASSWORD)
    (
        re.compile(
            r"\b([A-Za-z_][A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|"
            r"AUTH|BEARER|PRIVATE_KEY|ACCESS_KEY|SIGNING_KEY|CLIENT_SECRET|_PWD|_KEY)=)[^\s'\"&;|]+",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
    # Sensitive HTTP headers (Authorization / Proxy-Authorization / X-Api-Key / Cookie)
    (
        re.compile(
            r"((?:authorization|proxy-authorization)\s*:\s*(?:(?:bearer|basic|token|digest)\s+)?)[^'\"\r\n]+",
            re.IGNORECASE,
        ),
        r"\1<REDACTED>",
    ),
    (
        re.compile(r"((?:x-api-key|x-auth-token|cookie|set-cookie)\s*:\s*)[^'\"\r\n]+", re.IGNORECASE),
        r"\1<REDACTED>",
    ),
    # Known high-specificity token prefixes & JWTs
    (
        re.compile(
            r"\b(?:sk-ant-[A-Za-z0-9_-]{13,}|sk-proj-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{21,}"
            r"|github_pat_[A-Za-z0-9_]{13,}|gh[pousr]_[A-Za-z0-9]{16,}"
            r"|xox[bpars]-[A-Za-z0-9-]{11,}|glpat-[A-Za-z0-9_-]{10,}|AIza[A-Za-z0-9_-]{28,}"
            r"|(?:AKIA|ASIA)[A-Z0-9]{16}"
            r"|eyJ[A-Za-z0-9_-]{7,}\.eyJ[A-Za-z0-9_-]{7,}\.[A-Za-z0-9_-]{10,})\b"
        ),
        "<REDACTED>",
    ),
]


def _scrub_short_p_steps(s: str) -> str:
    """Scrub `-p<val>` and `-p <val>` only in steps invoking password-accepting tools."""
    parts = re.split(r"(\|\||&&|[|;])", s)
    for i in range(0, len(parts), 2):
        step = parts[i]
        if _SHORT_P_TOOL_RE.search(step):
            parts[i] = _SHORT_P_FLAG_RE.sub(
                lambda m: (
                    f"{m.group(1)} <REDACTED>"
                    if m.group(2).startswith((" ", "\t"))
                    else f"{m.group(1)}<REDACTED>"
                ),
                step,
            )
    return "".join(parts)


def _scrub_cell(value: Any) -> str:
    s = _scrub_short_p_steps(str(value))
    for pattern, repl in _SCRUB_PATTERNS:
        s = pattern.sub(repl, s)
    return s


def _strip_literals_and_comments(sql: str) -> str:
    """Replace string literals with `''` and SQL comments with spaces in one pass."""

    def _repl(match: re.Match[str]) -> str:
        if match.group("str") is not None:
            return "''"
        return " "

    return _SQL_LEX.sub(_repl, sql)


def _validate_select(sql: str) -> str | None:
    """Return an error string if the query is not a safe single SELECT/WITH, else None."""
    cleaned = _strip_literals_and_comments(sql).strip()
    if not cleaned:
        return "Only SELECT (and CTEs starting with WITH ... SELECT) are permitted."

    body = cleaned[:-1].rstrip() if cleaned.endswith(";") else cleaned
    if ";" in body:
        return "Multiple SQL statements are not permitted."

    if not re.match(r"^(SELECT|WITH)\b", body, re.IGNORECASE):
        return "Only SELECT (and CTEs starting with WITH ... SELECT) are permitted."

    m = _FORBIDDEN.search(body)
    if m:
        return f"Forbidden keyword '{m.group()}' detected — only read queries are allowed."
    return None


def _clamp_limit(raw: Any, default: int = 20, maximum: int = 200) -> int:
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return default
    return max(1, min(val, maximum))


def _fmt_rows(description, rows, *, truncated: bool = False, scrub: bool = True) -> str:
    if not rows:
        return "(no rows)"
    cols = [d[0] for d in description]
    rendered = [
        [_scrub_cell(r[i]) if scrub else str(r[i]) for i in range(len(cols))]
        for r in rows
    ]
    col_widths = [
        max(len(c), max((len(row[i]) for row in rendered), default=0))
        for i, c in enumerate(cols)
    ]
    sep = "-+-".join("-" * w for w in col_widths)
    header = " | ".join(c.ljust(col_widths[i]) for i, c in enumerate(cols))
    body = "\n".join(
        " | ".join(row[i].ljust(col_widths[i]) for i in range(len(cols)))
        for row in rendered
    )
    if truncated:
        note = f"\n({len(rows)} rows — truncated at {MAX_ROWS})"
    else:
        note = f"\n({len(rows)} rows)"
    return f"{header}\n{sep}\n{body}{note}"


def _execute_tool(db_path: Path, name: str, arguments: dict[str, Any]) -> str:
    """Execute one MCP tool call synchronously against `db_path` and return text output."""
    try:
        conn = _connect(db_path)
    except FileNotFoundError as e:
        return f"ERROR: {e}"

    try:
        if name == "list_tables":
            cur = conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' AND name NOT LIKE 'sqlite_%' "
                "ORDER BY name"
            )
            tables = [row[0] for row in cur.fetchall()]
            lines = []
            for t in tables:
                if not _SAFE_IDENT.match(t):
                    continue
                cnt = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                lines.append(f"{t:<30} {cnt} rows")
            return "\n".join(lines) if lines else "(no tables)"

        elif name == "describe_table":
            table = arguments.get("table", "")
            if not isinstance(table, str) or not _SAFE_IDENT.match(table):
                return "ERROR: Invalid table name — only alphanumeric + underscore allowed."
            cur = conn.execute(f"PRAGMA table_info({table})")
            rows = cur.fetchall()
            if not rows:
                return f"ERROR: Table '{table}' not found."
            lines = [
                f"{'col':<4} {'name':<25} {'type':<15} {'notnull':<8} {'pk'}",
                "-" * 60,
            ]
            for r in rows:
                lines.append(f"{r[0]:<4} {r[1]:<25} {r[2]:<15} {r[3]:<8} {r[5]}")
            return "\n".join(lines)

        elif name == "query":
            sql = arguments.get("sql", "")
            if not isinstance(sql, str):
                return "ERROR: 'sql' must be a string."
            params = arguments.get("params", [])
            if not isinstance(params, list):
                return "ERROR: 'params' must be a list."
            err = _validate_select(sql)
            if err:
                return f"ERROR: {err}"
            cur = conn.execute(sql, params)
            rows = cur.fetchmany(MAX_ROWS + 1)
            truncated = len(rows) > MAX_ROWS
            if truncated:
                rows = rows[:MAX_ROWS]
            return _fmt_rows(cur.description, rows, truncated=truncated)

        elif name == "recent_commands":
            limit = _clamp_limit(arguments.get("limit", 20))
            cur = conn.execute(
                "SELECT id, timestamp_iso, exit_code, duration_ms, cwd, command "
                "FROM commands ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            return _fmt_rows(cur.description, cur.fetchall())

        elif name == "failed_commands":
            limit = _clamp_limit(arguments.get("limit", 20))
            cur = conn.execute(
                "SELECT id, timestamp_iso, exit_code, cwd, command "
                "FROM commands WHERE exit_code != 0 ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            return _fmt_rows(cur.description, cur.fetchall())

        else:
            return f"ERROR: Unknown tool '{name}'"

    except sqlite3.Error as e:
        return f"SQL ERROR: {e}"
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# MCP server (imported lazily so unit tests run without `mcp` installed)
# ---------------------------------------------------------------------------


def build_server(db_path: Path):
    import mcp.types as types
    from mcp.server import Server

    app = Server("tapeworm-history")

    @app.list_tools()
    async def list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="query",
                description=(
                    "Run a read-only SQL SELECT query against the tapeworm shell history database. "
                    f"Results are capped at {MAX_ROWS} rows and scrubbed for credential shapes. "
                    "Only SELECT statements are permitted — no mutations."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "sql": {
                            "type": "string",
                            "description": "A SQL SELECT statement (CTEs allowed).",
                        },
                        "params": {
                            "type": "array",
                            "items": {},
                            "description": "Optional positional bind parameters (?1, ?2, ...).",
                            "default": [],
                        },
                    },
                    "required": ["sql"],
                },
            ),
            types.Tool(
                name="list_tables",
                description="List all tables in the tapeworm database with their row counts.",
                inputSchema={"type": "object", "properties": {}},
            ),
            types.Tool(
                name="describe_table",
                description="Show the column schema for a specific table.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "table": {
                            "type": "string",
                            "description": "Table name (alphanumeric + underscores only).",
                        }
                    },
                    "required": ["table"],
                },
            ),
            types.Tool(
                name="recent_commands",
                description="Return the N most recent commands with timestamp, exit code, and cwd.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "limit": {
                            "type": "integer",
                            "description": "Number of commands to return (default 20, max 200).",
                            "default": 20,
                        }
                    },
                },
            ),
            types.Tool(
                name="failed_commands",
                description="Return commands that exited non-zero, most recent first.",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "limit": {
                            "type": "integer",
                            "description": "Number of commands to return (default 20, max 200).",
                            "default": 20,
                        }
                    },
                },
            ),
        ]

    @app.call_tool()
    async def call_tool(name: str, arguments: dict) -> list[types.TextContent]:
        out = _execute_tool(db_path, name, arguments or {})
        return [types.TextContent(type="text", text=out)]

    return app


async def main():
    import mcp.server.stdio

    app = build_server(_db_path())
    async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options(),
        )


if __name__ == "__main__":
    asyncio.run(main())
