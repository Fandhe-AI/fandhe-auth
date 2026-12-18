//! TASK-773 の対象の行（UISF-4・26・30〜34）に、受け持つ試験があることの発見的な走査。
//! 行を満たした証拠ではなく、判定は人（ACPT-7）。UISF-29 は移管済みで対象に入れない。

const SOURCES: [(&str, &str); 6] = [
    ("uniform_failure.rs", include_str!("../uniform_failure.rs")),
    (
        "login_display_tests.rs",
        include_str!("login_display_tests.rs"),
    ),
    (
        "recovery_display_tests.rs",
        include_str!("recovery_display_tests.rs"),
    ),
    (
        "reinvite_display_tests.rs",
        include_str!("reinvite_display_tests.rs"),
    ),
    (
        "invitation/tests/uniform_display_tests.rs",
        include_str!("../invitation/tests/uniform_display_tests.rs"),
    ),
    (
        "approval_confirmation/tests/guidance_values_tests.rs",
        include_str!("../approval_confirmation/tests/guidance_values_tests.rs"),
    ),
];

const TARGET_IDS: [&str; 7] = [
    "UISF-4", "UISF-26", "UISF-30", "UISF-31", "UISF-32", "UISF-33", "UISF-34",
];

// ID の直後が数字でない出現（UISF-3 が UISF-30 に当たらない）。
fn mentions(line: &str, id: &str) -> bool {
    line.match_indices(id).any(|(i, _)| {
        !line[i + id.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
    })
}

// `#[test]` の直前の連続するコメント行に ID が現れるか。
fn covered(src: &str, id: &str) -> bool {
    let lines: Vec<&str> = src.lines().collect();
    lines.iter().enumerate().any(|(n, l)| {
        l.trim() == "#[test]"
            && lines[..n]
                .iter()
                .rev()
                .map(|c| c.trim_start())
                .take_while(|c| c.starts_with("//"))
                .any(|c| mentions(c, id))
    })
}

#[test]
fn task_773_target_rows_have_a_test() {
    for id in TARGET_IDS {
        assert!(
            SOURCES.iter().any(|(_, src)| covered(src, id)),
            "no test comment mentions {id}"
        );
    }
}

// 陽性対照: 存在しない ID は見つからず、前方一致は当たらない。
#[test]
fn task_773_scan_rejects_unknown_and_prefix_ids() {
    assert!(!SOURCES.iter().any(|(_, src)| covered(src, "UISF-99")));
    assert!(mentions("// UISF-30: x", "UISF-30"));
    assert!(!mentions("// UISF-30: x", "UISF-3"));
}
