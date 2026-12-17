//! TASK-609 8/8: グラント・認可要求の保留・系列の失効・回転でのセッションの有効性の一式の対応表（仮称。AUDB-48）。
//!
//! 対応づけは試験の読みで、行の充足を主張しない（AUDB-48 は検討中）。
//! `OPRV-24` のケースは試験用の上限 C で流しており、実際の上限 N の試験の代わりにならない（N は未決）。
//! 送信元ごとの計数・掃除のジョブの実行は組込み先の担当で、本体のケースに含まれない。

/// 一式の表の名前（ケースがどの表に属するか）。
pub const TABLES: [&str; 5] = [
    "auth_code::binding_mismatch_cases",
    "auth_code::grant_reflection_cases",
    "token::lineage_revocation_cases",
    "token::session_validity::session_validity_cases",
    "pending_authz::cases",
];

/// (ケース ID, 属する表, 対応づける行)。
pub const SUITE: [(&str, &str, &str); 11] = [
    ("AUDB-48/client_mismatch", TABLES[0], "OPRV-32"),
    ("AUDB-48/client_mismatch_race", TABLES[0], "OPRV-32"),
    ("AUDB-48/grant_reflection", TABLES[1], "OPRV-32"),
    ("AUDB-48/lineage-revoke", TABLES[2], "OPRV-53"),
    ("AUDB-48/rotate-revoked-session", TABLES[3], "AUDB-48"),
    ("AUDB-48/rotate-expired-session", TABLES[3], "AUDB-48"),
    ("AUDB-48/pending_roundtrip", TABLES[4], "OPRV-17"),
    (
        "AUDB-48/pending_find_then_resume_once",
        TABLES[4],
        "OPRV-23",
    ),
    ("AUDB-48/pending_expiry_boundary", TABLES[4], "OPRV-24"),
    ("AUDB-48/pending_capacity", TABLES[4], "OPRV-24"),
    ("AUDB-48/pending_purge", TABLES[4], "OPRV-24"),
];

/// 表の名前に属するケース ID（昇順）。0 件の表は実測なしとして呼び出し側で落とす（AUDB-6）。
pub fn ids_of(table: &str) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = SUITE
        .iter()
        .filter(|(_, t, _)| *t == table)
        .map(|(id, _, _)| *id)
        .collect();
    v.sort_unstable();
    v
}

/// 流した報告の ID の並びが、表の対応と過不足なく一致するかを検べる。
pub fn assert_table_matches(table: &str, mut executed: Vec<&str>) {
    let want = ids_of(table);
    assert!(!want.is_empty(), "unknown table (AUDB-6)");
    executed.sort_unstable();
    assert_eq!(executed, want, "対応表と流したケースの ID が一致する");
}
