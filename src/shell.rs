//! Shell integration snippets for eval in `.zshrc` / `.bashrc`.
//!
//! The `auto_embed` parameter adds `--embed` to the record call so each
//! command is embedded inline (Ollama must be reachable; failures are silent).
//!
//! Both hooks support:
//! - Synchronous millisecond start timestamps (`--started-at`) for exact burst ordering
//! - `TAPEWORM_DISABLE=1` kill switch
//! - Leading-space privacy skip (`HIST_IGNORE_SPACE` / `HISTIGNORE=" *"`)
//! - Re-source idempotency guard (`_TAPEWORM_LOADED`)
//! - Portable zero-fork timestamps via `$EPOCHREALTIME` (with `date +%s` fallback)

pub(crate) fn zsh_snippet(auto_embed: bool) -> String {
    let embed_flag = if auto_embed {
        " \\\n                --embed"
    } else {
        ""
    };
    format!(
        r#"
# --- tapeworm zsh integration ---
# Install: add `eval "$(tapeworm init --shell zsh)"` to ~/.zshrc

if [[ -z "${{_TAPEWORM_LOADED:-}}" ]]; then
_TAPEWORM_LOADED=1

export TAPEWORM_SESSION="$(tapeworm session-id)"
export TAPEWORM_SHELL="zsh"

zmodload zsh/datetime 2>/dev/null

_tw_start=0
_tw_cmd=""
_tw_gap=0
_tw_prev_end=0   # epoch ms when the last command finished
_tw_ran=0

function _tapeworm_now_ms() {{
    if [[ -n "$EPOCHREALTIME" ]]; then
        local _s="${{EPOCHREALTIME%%.*}}"
        local _us="${{EPOCHREALTIME#*.}}"
        print -r -- "${{_s}}${{_us[1,3]}}"
    else
        print -r -- "$(( $(date +%s) * 1000 ))"
    fi
}}

function _tapeworm_preexec() {{
    _tw_ran=1
    # Honor kill switch and leading-space privacy convention (HIST_IGNORE_SPACE)
    if [[ "${{TAPEWORM_DISABLE:-0}}" == "1" || "$1" == " "* ]]; then
        _tw_cmd=""
        return
    fi
    _tw_cmd="$1"
    _tw_start=$(_tapeworm_now_ms)
    # Gap = idle + think time since the last command finished
    if [[ "$_tw_prev_end" -gt 0 ]]; then
        _tw_gap=$(( _tw_start - _tw_prev_end ))
    else
        _tw_gap=0
    fi
}}

function _tapeworm_precmd() {{
    local _tw_exit=$?
    if [[ "$_tw_ran" -eq 1 ]]; then
        local _tw_end
        _tw_end=$(_tapeworm_now_ms)
        if [[ -n "$_tw_cmd" && "${{TAPEWORM_DISABLE:-0}}" != "1" ]]; then
            local _tw_duration=$(( _tw_end - _tw_start ))
            tapeworm record \
                --cmd="$_tw_cmd" \
                --cwd="$PWD" \
                --exit="$_tw_exit" \
                --duration="$_tw_duration" \
                --gap="$_tw_gap" \
                --started-at="$_tw_start" \
                --session="$TAPEWORM_SESSION"{embed_flag} \
                &>/dev/null &!
        fi
        _tw_cmd=""
        _tw_start=0
        _tw_gap=0
        _tw_ran=0
        # Always advance _tw_prev_end when a command ran (even if skipped) so the next
        # command's gap_ms does not absorb a skipped command's runtime.
        _tw_prev_end=$_tw_end
    fi
}}

autoload -Uz add-zsh-hook
add-zsh-hook preexec _tapeworm_preexec
add-zsh-hook precmd  _tapeworm_precmd
fi
# --- end tapeworm ---
"#,
        embed_flag = embed_flag
    )
}

pub(crate) fn bash_snippet(auto_embed: bool) -> String {
    let embed_flag = if auto_embed {
        " \\\n                        --embed"
    } else {
        ""
    };
    format!(
        r#"
# --- tapeworm bash integration ---
# Install: add `eval "$(tapeworm init --shell bash)"` to ~/.bashrc
# Note: bash pipeline capture reads `history 1`, so `set -o history` and
#       non-zero `HISTSIZE` are required. `HISTCONTROL=ignoredups`/`ignoreboth`
#       is automatically recovered for repeated commands.

if [[ -z "${{_TAPEWORM_LOADED:-}}" ]]; then
_TAPEWORM_LOADED=1

if [[ ! -o history || "${{HISTSIZE:-500}}" == "0" ]]; then
    printf 'tapeworm: warning: bash history is disabled (set +o history or HISTSIZE=0); commands will not be recorded\n' >&2
fi

export TAPEWORM_SESSION="$(tapeworm session-id)"
export TAPEWORM_SHELL="bash"

_tw_start=0
_tw_gap=0
_tw_prev_end=0
_tw_running=0
_tw_in_prompt=0
_tw_first_cmd=""
_tw_last_hist_num=""
_tw_last_hist_cmd=""

_tapeworm_now_ms() {{
    if [[ -n "${{EPOCHREALTIME:-}}" ]]; then
        local _s="${{EPOCHREALTIME%%.*}}"
        local _us="${{EPOCHREALTIME#*.}}"
        printf '%s%s\n' "$_s" "${{_us:0:3}}"
    else
        printf '%s000\n' "$(date +%s)"
    fi
}}

_tapeworm_debug() {{
    # Capture timing and the first simple command once per user command line.
    # The full command line (including pipes/lists) is read from `history 1` in precmd.
    if [[ "$_tw_in_prompt" == "0" && "$_tw_running" == "0" && "$BASH_COMMAND" != "_tapeworm_precmd"* ]]; then
        _tw_running=1
        _tw_first_cmd="$BASH_COMMAND"
        _tw_start=$(_tapeworm_now_ms)
        if [[ "$_tw_prev_end" -gt 0 ]]; then
            _tw_gap=$(( _tw_start - _tw_prev_end ))
        else
            _tw_gap=0
        fi
    fi
}}

_tapeworm_precmd() {{
    local _tw_exit=$?
    _tw_in_prompt=1

    if [[ "$_tw_running" == "1" ]]; then
        local _tw_end
        _tw_end=$(_tapeworm_now_ms)
        local _tw_hist
        _tw_hist=$(HISTTIMEFORMAT= builtin history 1)
        if [[ "$_tw_hist" =~ ^[[:space:]]*([0-9]+)[[:space:]\*][[:space:]](.*)$ ]]; then
            local _tw_num="${{BASH_REMATCH[1]}}"
            local _tw_cmd="${{BASH_REMATCH[2]}}"
            local _tw_should_record=0
            if [[ "$_tw_num" != "$_tw_last_hist_num" ]]; then
                _tw_last_hist_num="$_tw_num"
                _tw_last_hist_cmd="$_tw_cmd"
                _tw_should_record=1
            elif [[ -n "$_tw_last_hist_cmd" && "$_tw_cmd" == "$_tw_last_hist_cmd" && "$_tw_cmd" == "$_tw_first_cmd"* ]]; then
                # Under HISTCONTROL=ignoredups / ignoreboth / erasedups, repeating the
                # previous command keeps the same history number; verify _tw_first_cmd
                # matches the start of _tw_cmd so ignorespace/HISTIGNORE commands stay skipped.
                _tw_should_record=1
            fi
            if [[ "$_tw_should_record" == "1" && -n "$_tw_cmd" && "$_tw_cmd" != " "* && "${{TAPEWORM_DISABLE:-0}}" != "1" ]]; then
                local _tw_duration=$(( _tw_end - _tw_start ))
                # Subshell avoids interactive job-control `[1] Done` spam
                ( tapeworm record \
                    --cmd="$_tw_cmd" \
                    --cwd="$PWD" \
                    --exit="$_tw_exit" \
                    --duration="$_tw_duration" \
                    --gap="$_tw_gap" \
                    --started-at="$_tw_start" \
                    --session="$TAPEWORM_SESSION"{embed_flag} \
                    &>/dev/null & )
            fi
        fi
        _tw_running=0
        _tw_first_cmd=""
        _tw_start=0
        _tw_gap=0
        # Always advance _tw_prev_end when a command ran (even if skipped)
        _tw_prev_end=$_tw_end
    fi

    _tw_in_prompt=0
    return "$_tw_exit"
}}

# Seed baseline history number so existing history isn't recorded on shell startup
if [[ "$(HISTTIMEFORMAT= builtin history 1)" =~ ^[[:space:]]*([0-9]+)[[:space:]\*][[:space:]](.*)$ ]]; then
    _tw_last_hist_num="${{BASH_REMATCH[1]}}"
    _tw_last_hist_cmd="${{BASH_REMATCH[2]}}"
fi

# Register PROMPT_COMMAND *before* arming DEBUG trap so this assignment isn't recorded.
# Supports both bash >= 5.1 array PROMPT_COMMAND and traditional string PROMPT_COMMAND.
if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
    PROMPT_COMMAND=(_tapeworm_precmd "${{PROMPT_COMMAND[@]}}")
else
    PROMPT_COMMAND="_tapeworm_precmd${{PROMPT_COMMAND:+;$PROMPT_COMMAND}}"
fi
trap '_tapeworm_debug' DEBUG
fi
# --- end tapeworm ---
"#,
        embed_flag = embed_flag
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_all_record_flags(snippet: &str) -> bool {
        [
            "--cmd=",
            "--cwd=",
            "--exit=",
            "--duration=",
            "--gap=",
            "--started-at=",
            "--session=",
        ]
        .iter()
        .all(|flag| snippet.contains(flag))
    }

    // --- zsh ---

    #[test]
    fn zsh_has_all_record_flags() {
        assert!(has_all_record_flags(&zsh_snippet(false)));
    }

    #[test]
    fn zsh_registers_hooks_with_guards() {
        let s = zsh_snippet(false);
        assert!(s.contains("_TAPEWORM_LOADED"));
        assert!(s.contains("TAPEWORM_DISABLE"));
        assert!(s.contains("autoload -Uz add-zsh-hook"));
        assert!(s.contains("add-zsh-hook preexec _tapeworm_preexec"));
        assert!(s.contains("add-zsh-hook precmd  _tapeworm_precmd"));
    }

    #[test]
    fn zsh_gap_tracking_and_portable_timer() {
        let s = zsh_snippet(false);
        assert!(s.contains("_tw_prev_end"));
        assert!(s.contains("_tw_gap"));
        assert!(s.contains("EPOCHREALTIME"));
        assert!(!s.contains("date +%s%3N"));
    }

    #[test]
    fn zsh_fire_and_forget() {
        assert!(zsh_snippet(false).contains("&!"));
    }

    #[test]
    fn zsh_session_and_shell_export() {
        let s = zsh_snippet(false);
        assert!(s.contains("TAPEWORM_SESSION"));
        assert!(s.contains("TAPEWORM_SHELL=\"zsh\""));
        assert!(s.contains("tapeworm session-id"));
    }

    #[test]
    fn zsh_skips_leading_space() {
        assert!(zsh_snippet(false).contains(r#""$1" == " "*"#));
    }

    #[test]
    fn zsh_embed_toggle() {
        assert!(!zsh_snippet(false).contains("--embed"));
        assert!(zsh_snippet(true).contains("--embed"));
    }

    // --- bash ---

    #[test]
    fn bash_has_all_record_flags() {
        assert!(has_all_record_flags(&bash_snippet(false)));
    }

    #[test]
    fn bash_uses_history_1_and_recovers_ignoredups() {
        let s = bash_snippet(false);
        assert!(s.contains("HISTTIMEFORMAT= builtin history 1"));
        assert!(s.contains("_tw_first_cmd"));
        assert!(s.contains("_tw_last_hist_cmd"));
        assert!(s.contains("bash history is disabled"));
    }

    #[test]
    fn bash_registers_prompt_command_before_debug_trap() {
        let s = bash_snippet(false);
        let pc_pos = s.find("PROMPT_COMMAND=(_tapeworm_precmd").unwrap();
        let trap_pos = s.find("trap '_tapeworm_debug' DEBUG").unwrap();
        assert!(
            pc_pos < trap_pos,
            "PROMPT_COMMAND must be set before arming DEBUG trap to prevent self-recording"
        );
    }

    #[test]
    fn bash_handles_array_prompt_command_and_guards() {
        let s = bash_snippet(false);
        assert!(s.contains("declare -a"));
        assert!(s.contains("_TAPEWORM_LOADED"));
        assert!(s.contains("TAPEWORM_DISABLE"));
        assert!(s.contains("return \"$_tw_exit\""));
        assert!(s.contains("( tapeworm record"));
        assert!(s.contains("&>/dev/null & )"));
    }

    #[test]
    fn bash_embed_toggle() {
        assert!(!bash_snippet(false).contains("--embed"));
        assert!(bash_snippet(true).contains("--embed"));
    }

    #[test]
    fn bash_history_regex_parses_real_shapes() {
        // Exercise the exact bash regex against standard, *-modified, leading-space,
        // and multi-step pipeline `history 1` output formats.
        let script = r#"
re='^[[:space:]]*([0-9]+)[[:space:]\*][[:space:]](.*)$'
check() {
    local line="$1" exp_num="$2" exp_cmd="$3"
    [[ "$line" =~ $re ]] || exit 1
    [[ "${BASH_REMATCH[1]}" == "$exp_num" ]] || exit 2
    [[ "${BASH_REMATCH[2]}" == "$exp_cmd" ]] || exit 3
}
check "  123  echo one | grep one" "123" "echo one | grep one"
check "  124* cargo test && echo ok" "124" "cargo test && echo ok"
check "    5   leading space cmd" "5" " leading space cmd"
check "99999  ls -la" "99999" "ls -la"
"#;
        let status = std::process::Command::new("bash")
            .arg("-c")
            .arg(script)
            .status()
            .expect("bash should be available");
        assert!(
            status.success(),
            "bash history regex check failed: {status}"
        );
    }
}
