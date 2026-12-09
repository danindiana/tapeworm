//! Shell integration snippets for eval in `.zshrc` / `.bashrc`.
//!
//! The `auto_embed` parameter adds `--embed` to the record call so each
//! command is embedded inline (Ollama must be reachable; failures are silent).

pub fn zsh_snippet(auto_embed: bool) -> String {
    let embed_flag = if auto_embed { " \\\n            --embed" } else { "" };
    format!(r#"
# --- tapeworm zsh integration ---
# Install: add `eval "$(tapeworm init --shell zsh)"` to ~/.zshrc

export TAPEWORM_SESSION="$(tapeworm session-id)"
export TAPEWORM_SHELL="zsh"

zmodload zsh/datetime 2>/dev/null

_tw_start=0
_tw_cmd=""
_tw_gap=0
_tw_prev_end=0   # epoch ms when the last command finished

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
    # Honor leading-space privacy convention (HIST_IGNORE_SPACE)
    if [[ "$1" == " "* ]]; then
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
    if [[ -n "$_tw_cmd" ]]; then
        local _tw_end
        _tw_end=$(_tapeworm_now_ms)
        local _tw_duration=$(( _tw_end - _tw_start ))
        tapeworm record \
            --cmd="$_tw_cmd" \
            --cwd="$PWD" \
            --exit="$_tw_exit" \
            --duration="$_tw_duration" \
            --gap="$_tw_gap" \
            --session="$TAPEWORM_SESSION"{embed_flag} \
            &>/dev/null &!
        _tw_cmd=""
        _tw_start=0
        _tw_gap=0
        _tw_prev_end=$_tw_end
    fi
}}

autoload -Uz add-zsh-hook
add-zsh-hook preexec _tapeworm_preexec
add-zsh-hook precmd  _tapeworm_precmd
# --- end tapeworm ---
"#, embed_flag = embed_flag)
}

pub fn bash_snippet(auto_embed: bool) -> String {
    let embed_flag = if auto_embed { " \\\n            --embed" } else { "" };
    format!(r#"
# --- tapeworm bash integration ---
# Install: add `eval "$(tapeworm init --shell bash)"` to ~/.bashrc

export TAPEWORM_SESSION="$(tapeworm session-id)"
export TAPEWORM_SHELL="bash"

_tw_start=0
_tw_cmd=""
_tw_gap=0
_tw_prev_end=0
_tw_in_prompt=0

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
    # Guard against PROMPT_COMMAND self-recursion and overwriting on multi-step pipelines
    if [[ "$_tw_in_prompt" == "0" && -z "$_tw_cmd" && "$BASH_COMMAND" != "_tapeworm_precmd"* ]]; then
        # Honor leading-space privacy convention (HISTIGNORE=" *")
        if [[ "$BASH_COMMAND" == " "* ]]; then
            return
        fi
        _tw_cmd="$BASH_COMMAND"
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

    if [[ -n "$_tw_cmd" ]]; then
        local _tw_end
        _tw_end=$(_tapeworm_now_ms)
        local _tw_duration=$(( _tw_end - _tw_start ))
        # Subshell avoids interactive job-control `[1] Done` spam
        ( tapeworm record \
            --cmd="$_tw_cmd" \
            --cwd="$PWD" \
            --exit="$_tw_exit" \
            --duration="$_tw_duration" \
            --gap="$_tw_gap" \
            --session="$TAPEWORM_SESSION"{embed_flag} \
            &>/dev/null & )
        _tw_cmd=""
        _tw_start=0
        _tw_gap=0
        _tw_prev_end=$_tw_end
    fi
    _tw_in_prompt=0
    return "$_tw_exit"
}}

trap '_tapeworm_debug' DEBUG
PROMPT_COMMAND="_tapeworm_precmd${{PROMPT_COMMAND:+;$PROMPT_COMMAND}}"
# --- end tapeworm ---
"#, embed_flag = embed_flag)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn has_all_record_flags(snippet: &str) -> bool {
        ["--cmd=", "--cwd=", "--exit=", "--duration=", "--gap=", "--session="]
            .iter()
            .all(|flag| snippet.contains(flag))
    }

    // --- zsh ---

    #[test]
    fn zsh_has_all_record_flags() {
        assert!(has_all_record_flags(&zsh_snippet(false)));
    }

    #[test]
    fn zsh_registers_hooks() {
        let s = zsh_snippet(false);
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
        let s = zsh_snippet(false);
        assert!(s.contains("&!"));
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
        assert!(zsh_snippet(false).contains(r#"if [[ "$1" == " "* ]]"#));
    }

    #[test]
    fn zsh_no_embed_by_default() {
        assert!(!zsh_snippet(false).contains("--embed"));
    }

    #[test]
    fn zsh_embed_flag_when_enabled() {
        assert!(zsh_snippet(true).contains("--embed"));
    }

    // --- bash ---

    #[test]
    fn bash_has_all_record_flags() {
        assert!(has_all_record_flags(&bash_snippet(false)));
    }

    #[test]
    fn bash_debug_trap_and_prompt_command() {
        let s = bash_snippet(false);
        assert!(s.contains("trap '_tapeworm_debug' DEBUG"));
        assert!(s.contains("PROMPT_COMMAND"));
    }

    #[test]
    fn bash_gap_tracking_and_portable_timer() {
        let s = bash_snippet(false);
        assert!(s.contains("_tw_prev_end"));
        assert!(s.contains("_tw_gap"));
        assert!(s.contains("EPOCHREALTIME"));
        assert!(!s.contains("date +%s%3N"));
    }

    #[test]
    fn bash_fire_and_forget_subshell_and_exit_preserve() {
        let s = bash_snippet(false);
        assert!(s.contains("( tapeworm record"));
        assert!(s.contains("&>/dev/null & )"));
        assert!(s.contains("return \"$_tw_exit\""));
    }

    #[test]
    fn bash_session_and_shell_export() {
        let s = bash_snippet(false);
        assert!(s.contains("TAPEWORM_SESSION"));
        assert!(s.contains("TAPEWORM_SHELL=\"bash\""));
        assert!(s.contains("tapeworm session-id"));
    }

    #[test]
    fn bash_no_embed_by_default() {
        assert!(!bash_snippet(false).contains("--embed"));
    }

    #[test]
    fn bash_embed_flag_when_enabled() {
        assert!(bash_snippet(true).contains("--embed"));
    }

    #[test]
    fn bash_recursion_and_pipeline_guard() {
        let s = bash_snippet(false);
        assert!(s.contains("_tw_in_prompt"));
        assert!(s.contains("-z \"$_tw_cmd\""));
        assert!(s.contains("BASH_COMMAND") && s.contains("_tapeworm_precmd"));
    }
}
