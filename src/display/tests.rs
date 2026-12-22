use super::graph::escape_dot_label;
use super::*;

#[test]
fn truncate_chars_ascii_and_multibyte() {
    assert_eq!(truncate_chars("hello", 5), "hello");
    assert_eq!(truncate_chars("hello world", 5), "hell…");
    assert_eq!(truncate_chars("hello", 0), "");
    assert_eq!(truncate_chars("hello", 1), "…");
    let s = "echo 🚀 — 日本語テスト — done";
    let t = truncate_chars(s, 10);
    assert_eq!(t.chars().count(), 10);
    assert!(t.ends_with('…'));
}

#[test]
fn prefix_chars_multibyte_safe() {
    assert_eq!(prefix_chars("abcdef12345", 8), "abcdef12");
    assert_eq!(prefix_chars("αβγδεζηθικ", 4), "αβγδ");
    assert_eq!(prefix_chars("short", 8), "short");
}

#[test]
fn shorten_cwd_respects_path_boundary() {
    assert_eq!(shorten_cwd("/home/alice", "/home/alice"), "~");
    assert_eq!(shorten_cwd("/home/alice/proj", "/home/alice"), "~/proj");
    assert_eq!(
        shorten_cwd("/home/alice2/sibling", "/home/alice"),
        "/home/alice2/sibling"
    );
    assert_eq!(shorten_cwd("/tmp/other", "/home/alice"), "/tmp/other");
    assert_eq!(shorten_cwd("/tmp/other", ""), "/tmp/other");
}

#[test]
fn fmt_gap_and_duration() {
    assert_eq!(fmt_gap(-50), "0ms");
    assert_eq!(fmt_gap(450), "450ms");
    assert_eq!(fmt_gap(4_200), "4.2s");
    assert_eq!(fmt_gap(125_000), "2m5s");
    assert_eq!(fmt_gap(3_720_000), "1h2m");
    assert_eq!(fmt_duration(-10), "0s");
    assert_eq!(fmt_duration(45), "45s");
    assert_eq!(fmt_duration(125), "2m5s");
    assert_eq!(fmt_duration(3_720), "1h2m");
}

#[test]
fn fmt_local_from_iso_valid_and_fallback() {
    let formatted = fmt_local_from_iso("2026-03-26T18:00:00+00:00");
    assert_eq!(formatted.len(), 19);
    assert_eq!(fmt_local_from_iso("not-a-date"), "not-a-date");
    assert_eq!(fmt_local_from_iso("日本語の無効な日付文字列テスト1234567890").chars().count(), 19);
}

#[test]
fn escape_dot_label_escapes_quotes_backslashes_and_newlines() {
    assert_eq!(
        escape_dot_label("a\"b\\c\nd\re"),
        r#"a\"b\\c\nd\re"#
    );
}
