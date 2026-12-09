# tapeworm — Master Audit

**Date:** 2026-12-09
**Commit audited:** `1900248` (`master`, clean tree)
**Scope:** full source review (6,022 lines across 13 Rust modules + 2 Python files), build, both test suites, and runtime verification against the live 10,746-command database.

---

## 1. Verdict

The codebase is in good shape as *engineering*: it builds clean, `cargo clippy --all-targets` is silent, 132 Rust + 52 Python tests pass, every subcommand responds in under 20 ms at 10k rows, and the module boundaries are sensible. The internal docs (module-level doc comments, README) are unusually thorough.

The problems are not in the plumbing — they are in the three pillars the README advertises:

| Pillar | Claim | Reality |
|---|---|---|
| **Security** | "credential scrubbing before storage" | Real plaintext passwords are in the live DB; ordinary commands are irreversibly corrupted by false positives |
| **Observability** | "every command parsed into pipeline steps" | True under zsh. Under **bash, only the first simple command of each pipeline is ever recorded** |
| **Intelligence** | archetype classification | On 500 real sessions: 239 `unknown`, 213 `exploratory`, 46 `debugging`, **2** `focused` — the classifier barely discriminates |

Nothing here is a design dead end. The fixes are mostly localized, and the test scaffolding to verify them already exists.

### Verification performed

```
cargo build --release          ✅ clean, 34s
cargo clippy --release --all-targets  ✅ zero warnings
cargo test --release           ✅ 132 passed
pytest scripts/                ✅  52 passed  (needed a throwaway venv — see M12)
runtime smoke test, 10,746-cmd DB copy  ✅ all 12 subcommands, all <20 ms
pty-driven zsh + bash hook installs     ⚠️  bash broken (C1)
```

---

## 2. Finding register

| ID | Severity | Area | Finding |
|---|---|---|---|
| [C1](#c1) | 🔴 Critical | shell hook | bash records only the first simple command of a pipeline/list |
| [C2](#c2) | 🔴 Critical | redaction | Real credentials stored in plaintext (`-u user:pass`, `url://user:pass@`, `Authorization: Bearer`) |
| [C3](#c3) | 🔴 Critical | redaction | `-p` rule destroys ordinary commands, irreversibly (`mkdir -p`, `find -print`, `docker run -p`) |
| [H1](#h1) | 🟠 High | privacy | No delete/prune/rotate path — C2 is unfixable with the tool itself |
| [H2](#h2) | 🟠 High | privacy | History DB is world-readable (`0644`) |
| [H3](#h3) | 🟠 High | taint | `tee` / `-out` writers miss `FILE-SINK`: secret-to-disk reports "no sinks reached" |
| [H4](#h4) | 🟠 High | archetype | Entropy normalization makes the classifier near-useless; single-tool sessions → `unknown` |
| [H5](#h5) | 🟠 High | parser | Shell keywords (`for`, `do`, `done`, `then`, `while`) are recorded as tools |
| [H6](#h6) | 🟠 High | robustness | Panic on a non-char-boundary session-ID prefix (`db.rs:296`) |
| [M1](#m1) | 🟡 Medium | display | `shorten_cwd` has no path-boundary check (`~2/sibling`) |
| [M2](#m2) | 🟡 Medium | MCP | Read-only protects integrity, not confidentiality — whole history goes to the model |
| [M3](#m3) | 🟡 Medium | CLI | `taint` has no `--limit` / `--since`; loads and prints everything |
| [M4](#m4) | 🟡 Medium | CLI | `session archetype -l N` silently capped at 500 |
| [M5](#m5) | 🟡 Medium | shell hook | `PROMPT_COMMAND` append breaks array form (bash ≥5.1) and duplicates on re-source |
| [M6](#m6) | 🟡 Medium | shell hook | No kill switch (`TAPEWORM_DISABLE`), no path exclusions; `gap_ms` inflated after a skipped command |
| [M7](#m7) | 🟡 Medium | db | Three `IMMEDIATE` write transactions per `record`, even with no migration pending |
| [M8](#m8) | 🟡 Medium | config | No `deny_unknown_fields` — `config validate` cannot catch key typos |
| [M9](#m9) | 🟡 Medium | build | No MSRV declared, but `as_chunks` requires Rust ≥ 1.88 |
| [M10](#m10) | 🟡 Medium | packaging | No `LICENSE` file despite "MIT"; `Cargo.toml` lacks license/description/repository |
| [M11](#m11) | 🟡 Medium | embed | Strictly sequential embedding; aborts the whole run on one DB error |
| [M12](#m12) | 🟡 Medium | CI | No CI workflow; Python test deps undeclared |
| [L1–L9](#low) | ⚪ Low | various | Nine smaller items (perf, dead code, docs, filters) |

---

## 3. Critical

<a id="c1"></a>
### C1 — bash records only the first simple command of each pipeline

`src/shell.rs:101-116` captures `$BASH_COMMAND` from a `DEBUG` trap. Bash fires `DEBUG` **once per simple command**, so for `echo one | grep one` the trap fires twice, and the `-z "$_tw_cmd"` guard (added to prevent "overwriting on multi-step pipelines") locks in the *first* one and discards the rest.

Verified in a real pty session with the hook installed:

| Typed at the bash prompt | Stored in `commands` |
|---|---|
| `echo one \| grep one` | `echo one` |
| `cargo --version \| head -1` | `cargo --version` |
| `false && echo nope` | `false` |

`tapeworm pipes` reported *"No pipe bigrams recorded yet"* after a session full of pipelines.

Consequences under bash:
- `pipes`, `graph`, `tools`, `taint`, and `tool_entropy` (hence every archetype) operate on truncated data. A piped secret is literally unrecordable, so the entire security pillar is inert.
- **Exit code and duration are misattributed**: `precmd` records the final status of the whole list against the first command (`true | false` → stores `true` with exit 1).
- **The hook pollutes its own install**: the `trap ... DEBUG` on `src/shell.rs:144` is armed one line before the `PROMPT_COMMAND` assignment on line 145, so that assignment is itself recorded as a user command at every shell start. Confirmed — a literal `PROMPT_COMMAND="_tapeworm_precmd${PROMPT_COMMAND:+;$PROMPT_COMMAND}"` row appeared in the test DB.

zsh is correct on all of these (`preexec` receives the full command line; leading-space skipping works; no self-pollution).

**Fix.** Stop deriving the command from `$BASH_COMMAND`. Read it in `PROMPT_COMMAND` from `history 1` instead — the approach `atuin`/`bash-preexec` use:

```bash
_tapeworm_precmd() {
    local _tw_exit=$?
    local _tw_line
    _tw_line=$(HISTTIMEFORMAT= builtin history 1)
    _tw_line=${_tw_line#*[0-9]  }          # strip the history number
    [[ "$_tw_line" == "$_tw_last_line" ]] && return "$_tw_exit"   # same line, no new command
    _tw_last_line=$_tw_line
    ...
}
```
Either that, or declare bash unsupported and say so in the README. Shipping it as co-equal with zsh is the thing to avoid. Reverse the ordering of lines 144/145 regardless, and add an assertion to the `shell.rs` test module that a recorded corpus from the bash hook contains a multi-step pipeline.

---

<a id="c2"></a>
### C2 — real credentials are stored in plaintext

The redactor only understands credential *flags*. It has no model of credentials embedded in URLs, in `user:pass` pairs, or in header values. All of the following were stored verbatim (reproduced in a sandbox, then confirmed present in the live DB):

| Typed | Stored |
|---|---|
| `curl -u admin:hunter2 https://api.x` | unchanged |
| `git clone https://jeb:hunter2@github.com/x/y` | unchanged |
| `curl -H "Authorization: Bearer sk-ant-api03-…" …` | unchanged |
| `psql postgres://user:pw@host/db` | unchanged |

**This is not hypothetical on this machine.** `~/.local/share/tapeworm/history.db` currently contains a real device password in cleartext, in several rows, both as a `curl --digest -u "admin:<password>"` argument and inside an `rtsp://admin:<password>@192.168.1.64:554/…` URL passed to `ffmpeg`. I have deliberately not reproduced the value in this file, since this repo is published at `github.com/danindiana/tapeworm`. To see the rows:

```bash
sqlite3 "file:$HOME/.local/share/tapeworm/history.db?mode=ro" \
  "SELECT id, command FROM commands
   WHERE command LIKE '%://%:%@%' OR command LIKE '%Bearer %' OR command LIKE '%-u %:%';"
```

Rotate that credential, then delete the rows (see [H1](#h1) — there is currently no supported way to do the deletion).

**Fix.** Add three rules to `src/redact.rs`, each cheap and each high-yield:

1. **URL userinfo** — in any token matching `scheme://user:pass@host`, replace the password span. Covers `rtsp`, `postgres`, `mysql`, `https`, `redis`, `amqp`, `mongodb` in one rule.
2. **`user:pass` flag values** — for `-u`/`--user`/`--userinfo`, redact only the part after the first `:`, preserving the username (which is usually the useful half).
3. **Header values** — for `-H`/`--header` whose value matches `(?i)^(authorization|proxy-authorization|x-api-key|cookie)\s*:`, keep the header name and redact the value.

Then add a **shape-based** backstop for high-entropy secrets that appear bare, keyed on well-known prefixes rather than entropy heuristics (low false-positive rate): `sk-`, `sk-ant-`, `ghp_`, `gho_`, `github_pat_`, `AKIA`, `ASIA`, `xoxb-`, `xoxp-`, `glpat-`, `AIza`, and JWTs (`eyJ` + two dot-separated base64url segments).

Also widen `SECRET_LONG_FLAGS` (`src/redact.rs:35-53`): `--passphrase`, `--pwd`, `--jwt`, `--credential`, `--credentials`, `--session-token`, `--refresh-token`.

---

<a id="c3"></a>
### C3 — the `-p` rule destroys ordinary commands, irreversibly

`SECRET_SHORT_FLAGS = ["-p"]` (`src/redact.rs:56`) is applied two ways: as a standalone flag whose next token is eaten, and as a concatenated prefix where *any* token beginning with `-p` has its tail replaced (`src/redact.rs:129-143`). The README acknowledges `ssh -p 22` and calls it "err[ring] toward redaction." The actual blast radius is much wider. Measured by feeding real commands through the shipped binary:

| Typed | Stored |
|---|---|
| `mkdir -p /tmp/newdir` | `mkdir -p <REDACTED>` |
| `find . -type f -print` | `find . -type f -p<REDACTED>` |
| `find / -perm 0777` | `find / -p<REDACTED> 0777` |
| `docker run -p 8080:80 nginx` | `docker run -p <REDACTED> nginx` |
| `cp -pr src dst` | `cp -p<REDACTED> src dst` |
| `git log -p HEAD` | `git log -p <REDACTED>` |
| `ssh -p 2222 host` | `ssh -p <REDACTED> host` |

In the live database, **10 of the 34 rows containing `<REDACTED>` are `-p` false positives** — `mkdir -p`, `find -print`, `find -perm`, `nmap -Pn`. Zero of them involved a secret.

Two structural problems compound this:

- **It is destructive and irreversible.** There is no raw copy, no `--dry-run`, no undo. Those 10 commands are permanently unrecoverable, which also means they are wrong in `pipeline_steps.raw`, in the taint corpus, and in any embedding generated from them.
- **Changing the rule cannot repair old rows.** The `nmap -P<REDACTED>` rows prove the point: an earlier build matched `-p` case-insensitively, the current build does not, and the old rows stayed corrupted. Every future redaction change inherits this.

**Fix.** Make `-p` context-sensitive instead of unconditional. A short allowlist of tools where `-p` means "password" (`mysql`, `mysqldump`, `psql`, `mongo`, `redis-cli`, `smbclient`, `7z`, `zip`, `unzip`) covers nearly all true positives; for every other argv[0], leave `-p` alone. The tool name is already available — `parse::extract_tool` runs on the same string at `src/main.rs:298`, just after redaction. Reorder so the parse happens first and feed argv[0] into `redact_command`.

Separately: drop the concatenated-prefix rule for anything longer than `-p<value>` where the value looks like a word (`-print`, `-perm`, `-pr`), or restrict it to the same tool allowlist. And add `--dry-run` to let a user see what a rule change would do before it is applied.

---

## 4. High

<a id="h1"></a>
### H1 — no deletion, prune, or retention path

There is no `forget`, no `prune`, no `vacuum`, no `--db-path`, and no retention policy. The DB only grows (4.9 MB / 10,746 commands / 1,275 sessions today). The consequence is severe in combination with [C2](#c2): **having discovered a plaintext password in the history, the user cannot remove it with tapeworm.** The only route is hand-written SQL against the live file.

For a tool whose first pillar is "Security," a remediation command is table stakes:

```
tapeworm forget <pattern> [--dry-run]     # delete matching rows + cascade steps/embeddings
tapeworm prune --before <duration>        # retention
tapeworm rescan-redaction [--dry-run]     # re-apply current rules to stored rows
tapeworm vacuum                           # reclaim, and overwrite freed pages
```

`ON DELETE CASCADE` is already declared on both child tables and `PRAGMA foreign_keys=ON` is set (`src/db.rs:60`), so deletion is a one-statement job. Note for the implementation: SQLite leaves deleted content in freed pages, so `forget` should run `PRAGMA secure_delete=ON` before deleting, then `VACUUM`.

<a id="h2"></a>
### H2 — history DB is world-readable

```
-rw-r--r-- jeb /home/jeb/.local/share/tapeworm/history.db
drwxrwxr-x jeb /home/jeb/.local/share/tapeworm
```

`db::open` (`src/db.rs:31-40`) uses `create_dir_all` and `Connection::open` with no mode control, so the file inherits the `022` umask. Every local account can read the full command history of every shell, including the credentials from [C2](#c2). On a single-user desktop this is low impact; it is still wrong for this data class, and it is a two-line fix:

```rust
#[cfg(unix)]
{
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&path,  std::fs::Permissions::from_mode(0o600))?;
}
```
Apply to `history.db`, `-wal`, and `-shm`. Also fix the existing files on this machine (`chmod 700` the dir, `600` the db).

<a id="h3"></a>
### H3 — `tee` and `-out` writers miss `FILE-SINK`

`annotate` (`src/taint.rs:246-253`) only promotes a tainted `Passthrough` step to `FileSink` when `has_file_redirect` finds a `>`. `tee` writes to a *positional argument*, so a direct secret-to-disk write is labelled `PROPAGATED` and is not counted as a sink:

```
$ tapeworm taint
1 pipelines  no sinks reached                     ← wrong

[…] echo <REDACTED> | tee /tmp/leak.txt
   0  echo  [TAINT-SOURCE ]  echo <REDACTED>
   1  tee   [PROPAGATED   ]  tee /tmp/leak.txt  [tee: also writes to file]
```

The dim note on `src/display.rs:735-741` is the only signal, it is cosmetic, and `is_warning()` ignores it — so the headline count, the thing a user actually reads, says the opposite of the truth. The existing test `tee_propagates_and_file_write_flagged_in_display` encodes the wrong behaviour as correct.

Note that `is_response_writer` (`src/taint.rs:219-227`) *already* knows `tee` writes to disk. The same knowledge just isn't consulted on the taint path.

**Fix.** In the `stdin_tainted` + `Passthrough` branch, call `is_response_writer(tool, raw)` instead of `has_file_redirect(raw)`. Flip the test to assert `FileSink`. Same reasoning applies to `openssl … -out f`, `gpg … -o f`, and `python … > f` — extend `is_response_writer` with an `-out`/`-o` argument check for those tools.

<a id="h4"></a>
### H4 — the archetype classifier does not discriminate

Run over the real corpus (500 most recent sessions):

```
239  unknown
213  exploratory
 46  debugging
  2  focused
  0  burst
```

Two independent causes, both in `src/archetype.rs`:

**(a) Entropy is normalized by the session's own tool count.** `tool_entropy` (`src/archetype.rs:126-142`) divides by `log2(unique_tools_in_this_session)`. That makes the metric scale-free in exactly the wrong dimension: a 3-command session using 3 different tools scores a perfect 1.00, identical to a 200-command session using 40 tools evenly. Since short sessions dominate any real corpus, nearly everything lands above the 0.45 "exploratory" line. Observed on real sessions: 3 commands → `entropy 1.00` → `exploratory`; 4 commands → `0.95` → `exploratory`.

Normalize against a fixed reference instead, so breadth actually registers — e.g. `H / log2(min(step_count, 32))`, or keep raw Shannon `H` in bits and threshold on that. Either way, re-tune `FOCUSED_MAX_ENTROPY` against the real corpus rather than guessing, and consider gating `exploratory` on a minimum unique-tool count.

**(b) `0.0` is overloaded as both "no data" and "one tool only."** `tool_entropy` returns `0.0` when `unique < 2`, and `classify` (`src/archetype.rs:113-119`) treats `0.0` as missing and falls through to `Unknown`. So **the most focused session possible is classified `unknown`.** Verified: a session of `cargo build` / `cargo test` / `cargo clippy` → `unknown`, not `focused`.

That alone explains much of the 239. Make entropy an `Option<f64>` (or carry `unique_tool_count` into `SessionFeatures` and branch on it) so single-tool sessions classify as `focused`. The `--explain` view's "UNKNOWN (no gap data, no pipeline steps)" string on `src/display.rs:634` is already an admission that this state is being misreported.

Also note `burst` fired **zero** times in 500 sessions — worth checking whether `BURST_MAX_GAP_MS = 2000` is simply below the floor of real human cadence once `gap_ms` includes prompt round-trip.

<a id="h5"></a>
### H5 — shell keywords are recorded as tools

`extract_tool` (`src/parse.rs:229`) has no notion of shell grammar, so splitting `for i in 1 2 3; do echo $i; done` on `;` yields three "tools": `for`, `do`, `done`. This has already degraded the real corpus — the top transition edges in `tapeworm graph` on the live DB include:

```
| 4 | 11  | while | ; | do   |
| 5 | 10  | then  | ; | then |
```

Those are syntax, not workflow. They pollute `tools`, `pipes`, `graph`, and (because entropy is computed over `pipeline_steps`) every archetype as well — a single `for` loop contributes four distinct "tools" and can score entropy 1.00 on its own.

**Fix.** Add a keyword set to `extract_tool` and skip past it: `for`, `while`, `until`, `do`, `done`, `then`, `else`, `elif`, `fi`, `case`, `esac`, `in`, `function`, `select`, `coproc`, `{`, `}`, `!`. Treat them like the existing wrapper mechanism — `do echo $i` should yield `echo`, and `done` should yield `""` (already filtered out downstream by the `tool != ''` clauses). A migration to re-parse `pipeline_steps` from `commands.command` would clean the existing corpus.

<a id="h6"></a>
### H6 — panic on non-char-boundary session prefix

`src/db.rs:296` slices by byte: `&s[..s.len().min(12)]`. `session_id` comes from `$TAPEWORM_SESSION`, which is user-controlled, so a multibyte session ID whose 12th byte falls mid-character panics:

```
$ tapeworm session show aa
thread 'main' panicked at src/db.rs:296:28:
end byte index 12 is not a char boundary; it is inside 'あ' (bytes 11..14 of string)
```

`display.rs` already has `prefix_chars` (`src/display.rs:37-42`) for exactly this. Use it here. Worth a grep for other byte-indexed slices on DB-sourced strings — this is the only one I found, but the module has no local equivalent of the helper.

---

## 5. Medium

<a id="m1"></a>**M1 — `shorten_cwd` path-boundary bug.** `src/display.rs:50-56` uses a bare `starts_with`, so a sibling directory gets mangled: with `$HOME=/x/sbhome`, the cwd `/x/sbhome2/sibling` renders as `~2/sibling`. Confirmed at runtime. Require the next byte to be `/` or the string to end.

<a id="m2"></a>**M2 — the MCP server guards integrity, not confidentiality.** `scripts/tapeworm_mcp.py` is well built — `mode=ro` URI plus a single-pass lexer that strips literals and comments before validating (`_strip_literals_and_comments`, lines 72-84) is a genuinely careful design, and the 52 tests cover the evasion cases. But the threat it addresses is "the model mutates my history," while the realistic concern is the other direction: **an unconstrained `SELECT` hands the model the entire history, including the plaintext credentials from [C2](#c2).** Consider a column allowlist, a row filter that drops anything matching the credential-shape patterns, and a note in the README that enabling this server exposes shell history to the model provider.

<a id="m3"></a>**M3 — `taint` has no limits.** `db::tainted_step_rows` (`src/db.rs:833`) loads every step of every `<REDACTED>`-bearing command with no `LIMIT`, and `print_taint` prints all of them. Fine at 34 pipelines; unbounded by construction. Add `--limit` and `--since` for parity with `log`/`search`.

<a id="m4"></a>**M4 — `session archetype -l N` silently capped at 500.** `BASELINE_CAP` (`src/main.rs:420`) bounds the *fetch*, then line 437 slices to `limit`. `-l 600` quietly returns 500. Decouple: fetch `max(limit, BASELINE_CAP)`, or warn.

<a id="m5"></a>**M5 — `PROMPT_COMMAND` handling.** `src/shell.rs:145` appends as a string. Bash ≥5.1 allows `PROMPT_COMMAND` to be an *array*; `${PROMPT_COMMAND:+…}` reads only element 0, so a user's array-valued prompt silently loses its other elements. Re-sourcing `.bashrc` also prepends a second copy, double-recording every command. Detect the array case and `+=` into it; guard the whole snippet with `[[ -n "$_TAPEWORM_LOADED" ]] && return`.

<a id="m6"></a>**M6 — no kill switch, no exclusions, gap skew.** Three related hook gaps: (a) no `TAPEWORM_DISABLE=1` escape hatch for a shell where recording is unwanted; (b) no path or pattern exclusion list, so there is no way to say "never record anything under `~/secrets`" — the only privacy control is the leading-space convention; (c) `_tw_prev_end` is only updated inside the `if [[ -n "$_tw_cmd" ]]` branch (`src/shell.rs:65`), so when a leading-space command is skipped, the *next* command's `gap_ms` absorbs the skipped command's entire runtime. Update `_tw_prev_end` unconditionally.

<a id="m7"></a>**M7 — three write transactions per `record`.** `apply_migration` (`src/db.rs:144-168`) opens a `TransactionBehavior::Immediate` — a RESERVED write lock — *before* checking whether the migration is already applied, once per version. Every `tapeworm record` therefore takes and releases three write locks before inserting anything. Measured cost is small (≈5 ms per record end-to-end including process spawn), so this is not a latency bug, but it needlessly serializes concurrent terminals. Read `SELECT MAX(version)` on a plain connection first and skip the transaction entirely when the schema is current.

<a id="m8"></a>**M8 — config typos pass silently.** `Config` (`src/config.rs:7-13`) has no `#[serde(deny_unknown_fields)]`, so `auto_embeded = true` or `[olama]` is accepted and ignored — and `config validate`, whose whole purpose is catching this, reports "config is valid." Add the attribute and surface the resulting parse error as a validation `Error`.

<a id="m9"></a>**M9 — undeclared MSRV.** `embed::blob_to_vec` (`src/embed.rs:112-118`) uses `slice::as_chunks`, stabilized in Rust 1.88. The README says "Rust (stable, 2021 edition or later)", which is misleading — anything older than 1.88 fails to compile. Add `rust-version = "1.88"` to `Cargo.toml` and state it in the README. (A `chunks_exact(4)` rewrite would drop the requirement entirely, if a lower MSRV is wanted.)

<a id="m10"></a>**M10 — packaging metadata.** The README declares MIT; there is no `LICENSE` file. `Cargo.toml` has no `license`, `description`, `repository`, or `keywords`, so `cargo publish` would reject it and the GitHub repo shows no license.

<a id="m11"></a>**M11 — embedding throughput and error handling.** `tapeworm embed` (`src/main.rs:482-497`) issues one HTTP round-trip per command, serially — at the observed ~20 ms/embed that is roughly 3.5 minutes for the current 10,746 rows (only 39 are embedded today). Ollama's `/api/embed` takes an **array** `input`; batching 64 at a time would cut this by an order of magnitude and needs only a small change to `EmbedRequest` (`src/embed.rs:18-21`). Separately, `db::insert_embedding(...)?` propagates, so one DB error aborts the run and discards the remaining work, while HTTP errors are counted and tolerated — the asymmetry looks unintended.

<a id="m12"></a>**M12 — no CI; Python deps undeclared.** No `.github/workflows`. Given there are 184 tests across two languages, a workflow running `cargo test`, `cargo clippy -- -D warnings`, `cargo fmt --check`, and `pytest` would be cheap insurance. `pytest` is required by `scripts/test_tapeworm_mcp.py` but declared nowhere (I had to build a throwaway venv to run it); `mcp` is required at runtime and also undeclared. Add a `scripts/requirements.txt` or a `pyproject.toml` with both.

---

<a id="low"></a>
## 6. Low

| ID | Finding | Location |
|---|---|---|
| L1 | `cosine_similarity` recomputes the query magnitude for every corpus entry; pre-normalize the query once. `main.rs` also re-sorts results with an O(n²) `position` lookup. | `semantic.rs:5-17`, `main.rs:521-525` |
| L2 | Stale `#[allow(dead_code)]` on `AnnotatedStep::connector` — the field *is* read in `build_tainted_pipelines`. | `taint.rs:140-141` |
| L3 | `export` and `stats` accept no `--since`/`--session` filters, unlike `log`/`search`. Exporting is all-or-nothing (4.6 MB of JSON today). | `main.rs:359-374` |
| L4 | `has_output_flag` matches any token of length >2 starting with `-o`/`-O`, which will false-positive on unrelated flags. | `taint.rs:208-216` |
| L5 | No `--db-path` or `TAPEWORM_DB` override. Testing requires overriding `HOME`/`XDG_DATA_HOME`, and multi-profile use is impossible. | `db.rs:20-28` |
| L6 | README's MCP install line uses a relative script path (`-- python scripts/tapeworm_mcp.py`), which breaks from any other cwd. Use an absolute path. | `README.md:532` |
| L7 | Bare `&` (background job) is not a split point in `parse_pipeline`, so `sleep 1 & sleep 2` is one step. | `parse.rs:97-106` |
| L8 | `top_pipelines` relies on SQLite ≥3.44 ordered `GROUP_CONCAT`. Satisfied by bundled rusqlite 0.31 today, but undocumented and silently wrong on an older lib if the `bundled` feature is ever dropped. | `db.rs:670-699` |
| L9 | No `[profile.release]` tuning (`lto`, `codegen-units`, `strip`); the binary is 7.1 MB. | `Cargo.toml` |

---

## 7. What I'd do, in order

**Immediately, on this machine (not code changes):**
1. Rotate the device password exposed per [C2](#c2).
2. `chmod 700 ~/.local/share/tapeworm && chmod 600 ~/.local/share/tapeworm/history.db*` ([H2](#h2)).
3. Delete the credential-bearing rows by hand, then `VACUUM` ([H1](#h1)).

**Then, in the code — highest value first:**

| # | Work | Fixes | Effort |
|---|---|---|---|
| 1 | `tapeworm forget` / `prune` / `rescan-redaction`, with `--dry-run` | H1 | S |
| 2 | Make `-p` tool-scoped; add URL-userinfo, `user:pass`, and header rules; add token-prefix backstop | C2, C3 | M |
| 3 | Rewrite the bash hook on `history 1`; reorder trap/PROMPT_COMMAND; add a pipeline-fidelity test | C1, M5 | M |
| 4 | `0600`/`0700` on DB and parent | H2 | XS |
| 5 | Route the taint `Passthrough` branch through `is_response_writer`; flip the `tee` test | H3 | XS |
| 6 | Shell-keyword set in `extract_tool`, plus a re-parse migration for existing rows | H5 | S |
| 7 | Entropy: fixed-reference normalization + `Option<f64>` so single-tool → `focused`; re-tune thresholds on the real corpus | H4 | M |
| 8 | `prefix_chars` at `db.rs:296` | H6 | XS |
| 9 | CI workflow + `requirements.txt` + `LICENSE` + `rust-version` | M9, M10, M12 | S |
| 10 | Batch `/api/embed`; `--limit`/`--since` on `taint`; `deny_unknown_fields`; `shorten_cwd` boundary; migration fast path | M1, M3, M7, M8, M11 | S |

Items 1, 4, 5, 8 are each under an hour and remove the sharpest edges. Items 2 and 3 are where the real design thinking is.

---

## 8. Credit where due

Several things here are better than typical for a project this size, and are worth preserving through the refactors above:

- **The MCP SQL validator** strips literals and comments in a *single* lexer pass specifically so a quote inside a `--` comment can't mask a stacked statement — a subtle class of bug, handled deliberately, with tests that name the evasion.
- **UTF-8 discipline in `display.rs`** — `truncate_chars` and `prefix_chars` exist precisely because naive slicing panics, and there are multibyte tests for both. ([H6](#h6) is the one place the lesson didn't get applied.)
- **The migration ledger** (`schema_versions` + the `pragma_table_info` bootstrap guard for pre-ledger databases) handles the awkward real-world case correctly, and the tests cover the legacy-DB path explicitly.
- **`--explain` for archetypes** — showing the gate, the feature value, the threshold, and which gate fired is exactly the right affordance for a heuristic classifier, and it's what made [H4](#h4) diagnosable from the outside.
- **Taint propagation semantics** — the distinction between `CredentialUse` (credential consumed as an argument, stdout is the server's response, taint does *not* propagate) and `TaintSource` is a real insight, not a shortcut, and `ResponseSink` captures the follow-on concern that the distinction creates.
- **Zero clippy warnings, 184 passing tests, sub-20 ms queries on a 10k corpus.** The foundation is sound; the findings above are about what the code *means*, not how it's built.
