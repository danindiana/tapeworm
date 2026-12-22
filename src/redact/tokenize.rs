//! Shell-aware command tokenizer preserving exact whitespace, quotes, and operators.

#[derive(Debug, PartialEq)]
pub(super) enum Segment {
    Word(String),
    Whitespace(String),
    Operator(String),
}

/// Tokenize a shell command into words, whitespace, and top-level control operators,
/// preserving exact original spacing and newlines.
///
/// Tracks nested quote contexts inside `$(...)` and `(...)` via a stack so quoted
/// parentheses or mixed quotes inside command substitutions cannot desynchronize
/// token boundaries.
pub(super) fn tokenize(s: &str) -> Vec<Segment> {
    let mut segments: Vec<Segment> = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_backtick = false;
    // Saved `(in_single, in_double)` quote state for each open `$(` or `(`.
    let mut paren_stack: Vec<(bool, bool)> = Vec::new();
    let mut chars = s.chars().peekable();

    let flush_word = |segments: &mut Vec<Segment>, current: &mut String| {
        if !current.is_empty() {
            segments.push(Segment::Word(std::mem::take(current)));
        }
    };

    while let Some(ch) = chars.next() {
        let top_level = !in_single && !in_double && !in_backtick && paren_stack.is_empty();
        match ch {
            '\\' if !in_single => {
                current.push(ch);
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            '\'' if !in_double && !in_backtick => {
                in_single = !in_single;
                current.push(ch);
            }
            '"' if !in_single && !in_backtick => {
                in_double = !in_double;
                current.push(ch);
            }
            '`' if !in_single => {
                in_backtick = !in_backtick;
                current.push(ch);
            }
            '$' if !in_single && !in_backtick => {
                current.push(ch);
                if chars.peek() == Some(&'(') {
                    if let Some(open) = chars.next() {
                        current.push(open);
                    }
                    paren_stack.push((in_single, in_double));
                    in_single = false;
                    in_double = false;
                }
            }
            '(' if !in_single && !in_double && !in_backtick => {
                paren_stack.push((in_single, in_double));
                current.push(ch);
            }
            ')' if !in_single && !in_double && !in_backtick => {
                if let Some((prev_s, prev_d)) = paren_stack.pop() {
                    in_single = prev_s;
                    in_double = prev_d;
                }
                current.push(ch);
            }
            ' ' | '\t' | '\n' | '\r' if top_level => {
                flush_word(&mut segments, &mut current);
                let mut ws = String::new();
                ws.push(ch);
                while matches!(chars.peek(), Some(' ' | '\t' | '\n' | '\r')) {
                    if let Some(next_ws) = chars.next() {
                        ws.push(next_ws);
                    }
                }
                segments.push(Segment::Whitespace(ws));
            }
            ';' if top_level => {
                flush_word(&mut segments, &mut current);
                segments.push(Segment::Operator(";".to_string()));
            }
            '|' if top_level => {
                flush_word(&mut segments, &mut current);
                if chars.peek() == Some(&'|') {
                    chars.next();
                    segments.push(Segment::Operator("||".to_string()));
                } else if chars.peek() == Some(&'&') {
                    chars.next();
                    segments.push(Segment::Operator("|&".to_string()));
                } else {
                    segments.push(Segment::Operator("|".to_string()));
                }
            }
            '&' if top_level => {
                if chars.peek() == Some(&'&') {
                    flush_word(&mut segments, &mut current);
                    chars.next();
                    segments.push(Segment::Operator("&&".to_string()));
                } else if chars.peek() == Some(&'>')
                    || current.ends_with('>')
                    || current.ends_with('<')
                {
                    // Preserve redirection syntax (`&>`, `>&2`, `2>&1`, `<&0`).
                    current.push(ch);
                } else {
                    flush_word(&mut segments, &mut current);
                    segments.push(Segment::Operator("&".to_string()));
                }
            }
            _ => current.push(ch),
        }
    }
    flush_word(&mut segments, &mut current);
    segments
}
