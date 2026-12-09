# tapeworm — Master Audit #2 (Remediation Review)

**Date:** 2026-12-09
**Commit audited:** `8a7d7f4` (`master`, clean tree)
**Baseline:** `1900248` — the commit reviewed in [`AUDIT.md`](AUDIT.md)
**Diff:** +5,216 / −3,064 across 23 files; `src/` grew 6,022 → 7,660 lines
**Scope:** re-verification of all 30 prior findings by runtime test, plus a fresh pass for regressions and residuals.

---

## 1. Verdict

**All 30 findings from AUDIT.md are resolved.** Not nominally — I re-ran the original reproduction for each one, and every one now behaves correctly. Several were fixed beyond what was asked (`stats` and `export` gained time/session filters that were only requested for `log`; a whole `[privacy]` config section appeared where only a kill switch was suggested).

The three critical items in particular are genuinely fixed, not papered over:

| | Before | After |
|---|---|---|
| **C1** bash pipeline fidelity | `echo one \| grep one` → stored `echo one` | stored verbatim; exit codes correct; no self-pollution |
| **C2** credential leakage | `-u user:pass`, `url://u:p@h`, `Bearer …` stored plaintext | all redacted; `rescan-redaction` cleaned the real 12 leaked rows in 0.05 s |
| **C3** `-p` over-redaction | 9/9 ordinary commands corrupted | 9/9 preserved; `-p` now scoped per-step to password-accepting tools |

```
cargo build --release          ✅ clean, 49s (lto=true)
cargo clippy --all-targets      ✅ zero warnings
cargo fmt --check               ✅ clean
cargo test --release            ✅ 135 passed
pytest scripts/                 ✅  54 passed
10,746-command real corpus      ✅ all subcommands ≤ 0.01 s; v4 re-parse migration 0.06 s
pty-driven zsh + bash installs  ✅ both now faithful
binary size                     7.1 MB → 5.3 MB
```

There are **11 new or residual findings** below. One is high severity and predates this work (command ordering), one is a genuine trade-off introduced by the C1 fix (bash history coupling), and the rest are small. None undo the progress.

> ### ⚠️ The fixes are not live on this machine
> `/usr/local/bin/tapeworm` is dated **Mar 26 2026** — the pre-audit build. It does not have `rescan-redaction`. Consequently the live database is still unremediated:
> ```
> drwxrwxr-x  ~/.local/share/tapeworm          ← still group/world readable
> -rw-r--r--  ~/.local/share/tapeworm/history.db
> 10 rows still contain the plaintext device credential
> ```
> See [§5](#5-do-this-first) — this is three commands.

---

## 2. Status of the 30 prior findings

| ID | Finding | Status | Verification |
|---|---|---|---|
| **C1** | bash records only first simple command | ✅ **Fixed** | pty session: `echo one \| grep one`, `true \| false`, `cargo --version \| head -1` all stored verbatim with correct exit codes; 3 pipe bigrams recorded where previously 0. Rewritten on `history 1` + history-number dedup as recommended. ⚠ see [N2](#n2) |
| **C2** | real credentials in plaintext | ✅ **Fixed** | 10/10 leak shapes now redacted (URL userinfo, `-u user:pass`, `-H Authorization/X-Api-Key/Cookie`, `ghp_`/`sk-ant-`/`AKIA`/JWT prefixes). `curl -H "Accept: application/json"` correctly untouched. ⚠ see [N7](#n7) |
| **C3** | `-p` destroys ordinary commands | ✅ **Fixed** | all 9 originals preserved: `mkdir -p`, `find -print`, `find -perm`, `docker run -p`, `ssh -p`, `cp -pr`, `git log -p`, `nmap -Pn`, `tar -xzpf`. `-p` resolved **per pipeline step**, so `mkdir -p /tmp/a && mysql -p sekret` redacts only the second half — better than the single-argv0 scoping I suggested |
| **H1** | no deletion / prune / retention | ✅ **Fixed** | `forget`/`prune`/`rescan-redaction`/`vacuum` all present with `--dry-run`. Cascade verified (4 cmds/5 steps → 2/2). ⚠ see [N3](#n3), [N4](#n4) |
| **H2** | DB world-readable | ✅ **Fixed** | fresh DB: `drwx------` dir, `-rw-------` file, `-wal`/`-shm` included; covered by `open_sets_restrictive_unix_permissions` test |
| **H3** | `tee` misses FILE-SINK | ✅ **Fixed** | `annotate` now routes the `Passthrough` branch through `is_response_writer`, **and** keeps taint flowing past `tee` (both-sink-and-conduit) — a subtlety I did not call out. `openssl -out`/`gpg -o` covered too |
| **H4** | archetype doesn't discriminate | ✅ **Fixed** | 500 real sessions: `focused` **2 → 138**, `exploratory` 213 → 93, `unknown` 239 → 223. Fixed-reference entropy (log2 16) + `Option<f64>` + `EXPLORATORY_MIN_UNIQUE_TOOLS=4`. All 223 remaining `unknown` have 1–2 commands, i.e. correctly below `MIN_CMDS`. ⚠ see [N8](#n8) |
| **H5** | shell keywords as tools | ✅ **Fixed** | `while ; do` and `then ; then` gone from the real graph; v4 migration re-parses the whole corpus in 0.06 s. ⚠ see [N6](#n6) |
| **H6** | panic on multibyte session prefix | ✅ **Fixed** | `session show aa` on `aa日本語あ1`/`…2` → graceful ambiguity error; `prefix_chars` now lives in `db.rs` |
| **M1** | `shorten_cwd` path boundary | ✅ **Fixed** | sibling dir `…/v2c2/sibling` no longer collapses to `~2/sibling` |
| **M2** | MCP exposes history to the model | ✅ **Fixed** | output scrubber applied to every returned cell; 5/6 leak shapes caught. ⚠ see [N5](#n5) |
| **M3** | `taint` unbounded | ✅ **Fixed** | `-l/--limit` (default 50), `--since`, `--today` |
| **M4** | archetype limit capped at 500 | ✅ **Fixed** | `-l 600` → 601 rows; `-l 1300` → all 1,274 sessions |
| **M5** | `PROMPT_COMMAND` array/re-source | ✅ **Fixed** | `declare -p` array detection, `_TAPEWORM_LOADED` guard, trap armed *after* the assignment. Double-sourcing the zsh hook yields 1 row / 1 session |
| **M6** | no kill switch / exclusions / gap skew | ✅ **Fixed+** | `TAPEWORM_DISABLE=1` verified live in a pty (and the `export`/`unset` lines themselves aren't recorded); new `[privacy] exclude_paths` / `exclude_patterns` with `~` expansion and correct path-boundary matching; `_tw_prev_end` now always advances |
| **M7** | 3 write locks per `record` | ✅ **Fixed** | read-only `MAX(version)` fast path returns before any transaction once current |
| **M8** | config typos silently ignored | ✅ **Fixed** | `auto_embeded = true` → `unknown field 'auto_embeded', expected one of url, model, auto_embed`; exit 1 |
| **M9** | undeclared MSRV | ✅ **Fixed** | `rust-version = "1.88"` + README line 58. ⚠ see [N10](#n10) |
| **M10** | no LICENSE / Cargo metadata | ✅ **Fixed** | MIT `LICENSE`; license/description/repository/keywords/categories added |
| **M11** | sequential embedding | ✅ **Fixed** | `embed_batch` posts an array; `DEFAULT_BATCH_SIZE = 64`; `--batch-size` flag; `embed` single-call now wraps the batch path |
| **M12** | no CI, undeclared py deps | ✅ **Fixed** | `.github/workflows/ci.yml` (fmt + clippy `-D warnings` + test + pytest); `scripts/requirements.txt`. ⚠ see [N10](#n10) |
| **L1** | redundant cosine work | ✅ Fixed | query norm hoisted; `cosine_with_query_norm` |
| **L2** | stale `allow(dead_code)` | ✅ Fixed | no `allow(dead_code)` remains in `src/` |
| **L3** | no export/stats filters | ✅ **Fixed+** | both gained `--since`/`--today`/`--session` |
| **L4** | loose `-o` matching | ✅ Fixed | `has_output_flag(tool, raw)` is now tool-scoped, with per-tool arms for `openssl`/`gpg` |
| **L5** | no DB path override | ✅ Fixed | global `--db-path` + `$TAPEWORM_DB`, precedence documented |
| **L6** | relative MCP path in README | ✅ Fixed | absolute path shown |
| **L7** | bare `&` not a split point | ✅ Fixed | `&` handled, with `&>`/`>&` redirection guarded |
| **L8** | SQLite ≥3.44 undocumented | ✅ Documented | comment at `db.rs:898` |
| **L9** | no release profile tuning | ✅ Fixed | `lto`/`codegen-units=1`/`strip`; 7.1 MB → 5.3 MB |

### Spot-check: the real credential leak is now remediable

Against a copy of the live 10,746-command database:

```
$ tapeworm rescan-redaction --dry-run
⚠ 12 command(s) would be scrubbed (dry-run):
  #778: ffmpeg -rtsp_transport tcp -i "rtsp://admin:<REDACTED>@192.168.1.64:554/…"
  #779: curl -skN --digest -u "admin:<REDACTED>" "http://192.168.1.64/ISAPI/…"
  …
$ tapeworm rescan-redaction
✓ Scrubbed 12 command(s), refreshed pipeline_steps, dropped stale embeddings, and ran VACUUM.   [0.05s]
```
Post-run, zero credential-bearing rows remain (the 2 residual regex matches are an email in a URL query string, not a credential).

One permanent consequence worth stating plainly: **the 24 rows already corrupted by the old `-p` rule stay corrupted.** `rescan-redaction` can add redaction, never recover a destroyed value. That was predicted in AUDIT.md §C3 and is now locked in — a good argument for keeping `--dry-run` mandatory in habit for any future rule change.

---

## 3. New and residual findings

| ID | Severity | Finding |
|---|---|---|
| [N1](#n1) | 🟠 High | Rapid-fire commands are stored and displayed out of order |
| [N2](#n2) | 🟠 High | bash hook silently drops data under common `HISTCONTROL` settings |
| [N3](#n3) | 🟡 Medium | `forget` destroys data with no confirmation — a broad pattern wipes everything |
| [N4](#n4) | 🟡 Medium | "secure delete" is stronger wording than the mechanism delivers |
| [N5](#n5) | 🟡 Medium | MCP scrubber misses concatenated `-p<password>` |
| [N6](#n6) | ⚪ Low | Tool corpus still collects junk from pasted code / function definitions |
| [N7](#n7) | ⚪ Low | Redaction residuals: `MYSQL_PWD=`, `*_KEY=`, token-as-username URLs |
| [N8](#n8) | ⚪ Low | `burst` archetype fires on no genuine session |
| [N9](#n9) | ⚪ Low | Test count barely moved against ~1,600 new lines |
| [N10](#n10) | ⚪ Low | CI has no MSRV job despite a declared `rust-version` |
| [N11](#n11) | ⚪ Low | README's bash section omits the new history-settings dependency |

---

<a id="n1"></a>
### N1 — rapid-fire commands are stored and displayed out of order 🟠

Not a regression — this design predates the audit and I missed it the first time. It is now the most consequential correctness issue left.

`timestamp_unix` is assigned inside `CommandRecord::from_input` — i.e. **when the detached `record` process runs**, not when the command started — at one-second resolution. `id` is then assigned in whatever order those background processes win the write lock. Eight commands typed in order through a pty zsh session:

```
executed:  c01 c02 c03 c04 c05 c06 c07 c08
stored:    c01 c06 c08 c07 c03 c04 c05 c02     ← all share timestamp_unix 1796826335
```

`tapeworm log` and `session show` order by `timestamp_unix, id` (`db.rs:420`, `db.rs:447`), so they display that scrambled order verbatim. Worse, `failure_chains` pairs failures with "what you ran next" using `LEAD(id) OVER (PARTITION BY session_id ORDER BY timestamp_unix ASC, id ASC)` (`db.rs:632`) — so **inside any one-second window the recovery command attributed to a failure is effectively arbitrary.** Burst sessions, the one archetype defined by sub-second cadence, are precisely the ones most affected.

**Fix.** The hook already computes `_tw_start` in milliseconds. Pass it through:

```
tapeworm record --started-at "$_tw_start" …
```
Add a `timestamp_ms INTEGER` column (migration v5, defaulting to `timestamp_unix * 1000` for existing rows), order every query by it, and use it in the `LEAD` window. `gap_ms` histograms are unaffected — they are computed shell-side and were always correct.

<a id="n2"></a>
### N2 — bash hook silently drops data under common history settings 🟠

The `history 1` rewrite fixed pipeline fidelity, but it couples recording to bash's history configuration. Measured in pty sessions running `echo A; echo A; echo B`:

| `.bashrc` setting | Recorded |
|---|---|
| *(none)* | `echo A`, `echo A`, `echo B` ✅ |
| `HISTCONTROL=ignoredups` | `echo A`, `echo B` — **duplicate silently dropped** |
| `HISTCONTROL=erasedups` | `echo A`, `echo B` — same |
| `set +o history` | **nothing at all** (database never created) |
| `HISTSIZE=0` | **nothing at all** |

`ignoredups` is not exotic. `/etc/skel/.bashrc` on this machine sets `HISTCONTROL=ignoreboth` (= `ignorespace` + `ignoredups`) — the Debian/Ubuntu default — and so does `~/.bashrc` line 41. **A bash user on a stock Ubuntu box loses every repeated command**, which disproportionately hits exactly the commands worth analysing (`cargo build` run six times in a row collapses to one row, distorting `tools`, `stats`, failure chains, and burst detection).

This is a real trade-off, not a mistake: the old approach recorded duplicates but truncated pipelines. Still, silent data loss should be surfaced.

**Fix.** Either of:
- Dedupe on `(history number, command text)` rather than history number alone, and when the number is unchanged *but a new command clearly ran* (the DEBUG trap fired and `_tw_running` was set), record it anyway — this recovers `ignoredups` without re-introducing the pipeline truncation.
- Detect the hostile cases at `tapeworm init --shell bash` time and emit a `# warning:` comment plus a README note: `HISTCONTROL`, `HISTIGNORE`, `HISTSIZE=0`, and `set +o history` all affect fidelity.

Ideally both. zsh is unaffected — `preexec` receives the command line directly.

<a id="n3"></a>
### N3 — `forget` destroys data with no confirmation 🟡

New foot-gun introduced by the H1 fix. `forget` takes a *substring*, applies it immediately, and has no undo:

```
$ tapeworm forget o
✓ Deleted 6 command(s) (with secure_delete + VACUUM).
$ sqlite3 … "select count(*) from commands"
0
```

A one-character pattern wiped the entire history. `--dry-run` exists but is opt-in, and the destructive path runs `VACUUM` immediately so there is no recoverable free-page residue either. On a 10k-command corpus a mistyped `tapeworm forget e` is unrecoverable.

**Fix.** Require explicit consent when the match set is large: prompt (or demand `--yes`) when matches exceed, say, 50 rows or 10% of the corpus; and consider inverting the default so `forget` previews unless `--apply`/`--yes` is given. A `--before`-style `VACUUM INTO` backup written next to the DB before deletion would make the operation reversible for the cost of one file copy.

<a id="n4"></a>
### N4 — "secure delete" claims more than the mechanism delivers 🟡

`forget`, `prune`, `rescan_redaction`, and `vacuum` all run `PRAGMA secure_delete=ON` then `VACUUM`, and the CLI reports *"(with secure_delete + VACUUM)"*. The ordering is right (pragma before the delete), but the guarantee is weaker than the phrasing suggests:

- The database is in **WAL** mode. Deleted page images are written to `history.db-wal` and persist until checkpoint; `secure_delete` does not zero WAL frames.
- `VACUUM` rebuilds the database into a fresh file and releases the old pages to the filesystem — the bytes commonly remain in unallocated blocks, especially on CoW filesystems and SSDs with wear levelling.
- Any backup, snapshot, or sync (Timeshift, btrfs snapshots, rsync targets) retains the pre-deletion copy regardless.

For the actual use case — "I pasted a password into my shell, get it out of my history" — this is good enough to be worth doing, but the user should know what it does and does not promise.

**Fix.** Checkpoint and truncate the WAL (`PRAGMA wal_checkpoint(TRUNCATE)`) after deleting, and soften the message to something like `✓ Deleted 12 command(s); database compacted (see README on erasure limits)`. Add a short README paragraph naming the three residue paths above and noting that a rotated credential is the only real remedy.

<a id="n5"></a>
### N5 — MCP output scrubber misses concatenated `-p<password>` 🟡

The new defence-in-depth scrubber in `scripts/tapeworm_mcp.py` catches 5 of 6 leak shapes:

```
SCRUBBED  curl -skN --digest -u "admin:<REDACTED>" http://…
SCRUBBED  ffmpeg -i "rtsp://admin:<REDACTED>@192.168.1.64:554/…"
SCRUBBED  curl -H "Authorization: Bearer <REDACTED>" https://x
SCRUBBED  git clone https://jeb:<REDACTED>@github.com/x/y
SCRUBBED  export GITHUB_TOKEN=<REDACTED>
as-is     mysql -u root -ps3cr3t          ← leaks
```

The Rust redactor handles this at record time, so only rows written before the fix are exposed — and `rescan-redaction` closes that window. But the whole point of this layer is to catch what the record-time rules missed, so it should not be missing a rule the record-time path already has. Add the `(-p)([^\s'"]+)` form, scoped to the same password-tool list (`mysql`, `psql`, `redis-cli`, …) to avoid re-introducing the C3 false positives on the read path.

<a id="n6"></a>
### N6 — tool corpus still collects junk from pasted code ⚪

The keyword fix removed `for`/`do`/`done`/`then`/`while`, but `extract_tool` still accepts tokens containing shell metacharacters, so multi-line pastes and function definitions become "tools". From the real corpus after the v4 re-parse:

```
_mc_precmd(){                9     ← and a weight-9 edge in `tapeworm graph`
precmd_functions+=(_mc_precmd 9
print(f"-                    3
print(f"Cost                 2
j∈Sorted(Pi,l,:              1
```

Cosmetic, but it puts a shell-function fragment in the top 7 graph edges on real data. **Fix:** reject candidate tool names containing any of `(){}$"'`<>` (return `""`, which existing `tool != ''` filters already drop), and treat a step whose first token is a function definition as untooled.

<a id="n7"></a>
### N7 — redaction residuals ⚪

Three narrow gaps remain, all verified:

| Input | Stored | Why |
|---|---|---|
| `env MYSQL_PWD=x mysql -p hunter` | `MYSQL_PWD=x` kept (the `-p` half is redacted) | `PWD` is not in `SECRET_ENV_SUBSTRINGS`; `MYSQL_PWD` is *the* canonical MySQL env var |
| `DEPLOY_KEY=xyz ./ship.sh` | kept | list has `PRIVATE_KEY`/`ACCESS_KEY`/`API_KEY`/`SIGNING_KEY` but not a generic `_KEY` suffix |
| `git clone https://token@github.com/x/y` | kept | userinfo with no `:` — GitHub's documented PAT URL form. Caught only if the token matches a known prefix (`ghp_…` does) |

**Fix:** add `PWD` and a trailing-`_KEY`/`_SECRET` suffix rule to the env matcher; redact colon-less URL userinfo when it is longer than ~16 chars and not a known-safe word.

<a id="n8"></a>
### N8 — `burst` fires on no genuine session ⚪

`burst` is still 0 across the 500 most recent sessions. Raw SQL finds exactly 4 eligible sessions in the full 1,274 — and all four rank 750–1129 by recency (outside the display window) with mean gaps of **2–6 milliseconds**, i.e. synthetic rows from early testing where every command carries the same timestamp. So the gate is reachable, just never by real typing.

Not a defect, and it will partly resolve itself once [N1](#n1) gives gaps a trustworthy basis. Worth revisiting `BURST_MAX_GAP_MS = 2000` against the real gap distribution afterwards — human "muscle memory" cadence including prompt round-trip may simply live above 2 s.

<a id="n9"></a>
### N9 — test growth lags the new surface ⚪

Rust tests went **132 → 135** (+3) and Python **52 → 54** (+2) against ~1,600 net new lines, four new destructive subcommands, five new redaction families, a rewritten bash hook, and a data-rewriting migration. The new tests that do exist are well chosen (`forget_prune_and_rescan_redaction`, `open_sets_restrictive_unix_permissions`, `v4_migration_reparses_shell_keywords_out_of_pipeline_steps`, `tainted_step_rows_respects_limit_and_since`), but several bundle many assertions into one function, so a failure localizes poorly and gaps are easy to miss — [N5](#n5) is exactly the kind of hole a per-rule table test would have caught.

Highest-value additions: one case per redaction rule (as a table-driven test over the before/after matrix in §2), the bash `history 1` regex against real `history` output shapes (plain, `*`-modified, `HISTTIMEFORMAT` set, multi-line entries), and a `forget` test asserting the confirmation behaviour once [N3](#n3) lands.

<a id="n10"></a>
### N10 — CI does not test the declared MSRV ⚪

`Cargo.toml` pins `rust-version = "1.88"`, but `ci.yml` only runs `dtolnay/rust-toolchain@stable`, which proves the code builds on *current* stable (1.100 here) and nothing about 1.88. Add a second job with `toolchain: 1.88.0` running `cargo check --all-targets`, or drop the pin. (`cargo test --all-targets` also skips doc-tests — `--all-targets` plus a plain `cargo test` would cover both.)

<a id="n11"></a>
### N11 — README bash section omits the history dependency ⚪

The install snippet for bash is now three lines with no caveats, while its correctness depends on `HISTCONTROL`, `HISTIGNORE`, `HISTSIZE`, and `set -o history` ([N2](#n2)). The README documents every other new surface well — `forget`, `prune`, `rescan-redaction`, `vacuum`, `TAPEWORM_DISABLE`, `exclude_paths`, `--db-path`, `$TAPEWORM_DB`, `--batch-size`, MSRV are all covered — so this is the one gap.

---

## 4. What I'd do, in order

| # | Work | Fixes | Effort |
|---|---|---|---|
| 0 | **Install the new binary and remediate the live DB** (see below) | — | XS |
| 1 | `--started-at` + `timestamp_ms` column (migration v5), order everything by it | N1 | S |
| 2 | Recover `ignoredups` in the bash hook; warn at `init` on hostile history settings | N2, N11 | S |
| 3 | Confirmation / `--yes` threshold on `forget`; optional `VACUUM INTO` backup | N3 | XS |
| 4 | `wal_checkpoint(TRUNCATE)` after deletes; soften the erasure wording + README note | N4 | XS |
| 5 | Concatenated `-p` rule in the MCP scrubber | N5 | XS |
| 6 | Reject tool names containing shell metacharacters | N6 | XS |
| 7 | `PWD` / `*_KEY` env substrings; colon-less URL userinfo | N7 | XS |
| 8 | Table-driven per-rule redaction tests; bash history-regex tests | N9 | S |
| 9 | MSRV job in CI | N10 | XS |
| 10 | Re-tune `BURST_MAX_GAP_MS` once N1 lands | N8 | S |

Items 3–7 and 9 are each well under an hour. Item 1 is the one with real design content left.

---

## 5. Do this first

The code is fixed; this machine is not. In order:

```bash
# 1. Ship the fixed binary (the installed one is from Mar 26 2026)
sudo install -m755 target/release/tapeworm /usr/local/bin/tapeworm

# 2. Scrub the live history — this is the real device credential from AUDIT.md §C2
tapeworm rescan-redaction --dry-run     # expect ~12 rows
tapeworm rescan-redaction

# 3. Permissions fix applies itself on the next write-open; force it now
tapeworm vacuum
stat -c '%A %n' ~/.local/share/tapeworm ~/.local/share/tapeworm/history.db*
```

Then re-install the shell hook so the C1/M5/M6 fixes take effect (`eval "$(tapeworm init --shell zsh)"` already in `~/.zshrc` picks up the new snippet on the next shell).

Two things step 2 cannot do: it will not recover the 24 rows the old `-p` rule corrupted, and **it does not rotate the credential.** The password was in plaintext on disk in a world-readable file for roughly eight months; scrubbing the record is housekeeping, not containment. Rotate it on the device.

---

## 6. Notes on the remediation work

Worth saying explicitly, since the first audit was mostly a list of problems:

- **Several fixes are better than what I proposed.** I suggested scoping `-p` to argv[0] of the whole command; the implementation scopes it per *pipeline step*, so `mkdir -p /tmp/a && mysql -p sekret` redacts only the right half. I flagged `tee` as a missing FILE-SINK; the fix also recognized that `tee` is simultaneously a sink *and* a conduit and kept taint flowing past it — which the original code got wrong in the other direction.
- **H4 was fixed at the root, not the symptom.** Changing `tool_entropy` to `Option<f64>` and adding `unique_tools` to `SessionFeatures` addressed the actual conflation (missing data vs. single tool) rather than nudging thresholds until the histogram looked better. `focused` going 2 → 138 on unchanged real data is the evidence.
- **The v4 migration is the right call.** Re-parsing 10,746 commands to clean the existing corpus — rather than only fixing new records — took 0.06 s and is what made H5's improvement visible immediately on real data.
- **Scope discipline held in both directions.** Nothing in the diff is unrelated to a finding, and the two places it went beyond scope (`stats`/`export` filters, the `[privacy]` section) are natural completions of what was asked rather than new inventions.
- **`--dry-run` on every destructive command**, before being asked twice. That is the difference between a remediation tool someone will actually run against real history and one they won't.
