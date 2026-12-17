//! TASK-717 5/8（#5217）: Plugin の契約の版と本体の版の対応表の照合。根拠は `LIB-8`・`LIB-10`・`PLG-37`・
//! `D-2026-11-21-9` の (4)(c)。完全一致の照合で、発見的な走査ではない。
//! 規則 ID（`PV0`〜`PV6`）は記録 `docs/records/task-717-plugin-contract.md` の中の呼び名で、書き手の提案。
//! 合格は人のレビュー（TASK-83）の代わりにならず、`LIB-10` を確定にしない（`ACPT-7`・`CG-2`）。

use fandhe_auth_core::plugin_registry::PluginContractVersion;

const TABLE: &str = include_str!("../plugin-contract-versions.md");
const HEADER: &str = "| 本体の版 | 契約の版 |";
const SEP: &str = "|---|---|";

type Ver = (u64, u64, u64);
type Row = (Ver, (u16, u16));

fn num(s: &str) -> Option<u64> {
    let ok = !s.is_empty()
        && s.len() <= 9
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if ok { s.parse().ok() } else { None }
}

fn parse_pkg(s: &str) -> Option<Ver> {
    let p: Vec<&str> = s.split('.').collect();
    match p.as_slice() {
        [a, b, c] => Some((num(a)?, num(b)?, num(c)?)),
        _ => None,
    }
}

fn parse_contract(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once('.')?;
    Some((num(a)?.try_into().ok()?, num(b)?.try_into().ok()?))
}

/// 表を厳密に読む。`|` で始まる行は見出し・区切り・データ行のどれかで、この順に並ばなければならない。
fn read_table(table: &str) -> Option<Vec<Row>> {
    let (mut h, mut s) = (0, 0);
    let mut rows = Vec::new();
    for line in table.lines().filter(|l| l.starts_with('|')) {
        if line == HEADER {
            if h != 0 || s != 0 || !rows.is_empty() {
                return None;
            }
            h += 1;
        } else if line == SEP {
            if h != 1 || s != 0 || !rows.is_empty() {
                return None;
            }
            s += 1;
        } else {
            if h != 1 || s != 1 {
                return None;
            }
            let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            let [a, b] = cells.as_slice() else {
                return None;
            };
            if !line.starts_with("| ") || !line.ends_with(" |") {
                return None;
            }
            rows.push((parse_pkg(a)?, parse_contract(b)?));
        }
    }
    (h == 1 && s == 1 && !rows.is_empty()).then_some(rows)
}

/// cargo の読みで major に上がるか（`scripts/deprecation-lib.sh` の `dep_major_raised` と同じ定義）。
fn major_raised(a: Ver, b: Ver) -> bool {
    let i = if a.0 != b.0 {
        0
    } else if a.1 != b.1 {
        1
    } else {
        2
    };
    let j = if a.0 != 0 {
        0
    } else if a.1 != 0 {
        1
    } else {
        2
    };
    i <= j
}

/// 違反した規則 ID を返す。空なら合格。
fn check(table: &str, pkg: &str, current: (u16, u16)) -> Vec<&'static str> {
    let Some(rows) = read_table(table) else {
        return vec!["PV0"];
    };
    let mut v = Vec::new();
    for w in rows.windows(2) {
        let ((p0, c0), (p1, c1)) = (w[0], w[1]);
        if p1 <= p0 {
            v.push("PV1");
        }
        if c1 < c0 {
            v.push("PV4");
        }
        if c1.0 > c0.0 && !major_raised(p0, p1) {
            v.push("PV5");
        }
        if c1.0 == c0.0 && c1.1 > c0.1 && p0.0 >= 1 && p1.0 == p0.0 && p1.1 == p0.1 {
            v.push("PV6");
        }
    }
    let last = rows[rows.len() - 1];
    if parse_pkg(pkg) != Some(last.0) {
        v.push("PV2");
    }
    if last.1 != current {
        v.push("PV3");
    }
    v
}

fn cur() -> (u16, u16) {
    let c = PluginContractVersion::CURRENT;
    (c.major(), c.minor())
}

fn t(rows: &[&str]) -> String {
    let mut s = format!("{HEADER}\n{SEP}\n");
    for r in rows {
        s.push_str(&format!("| {} |\n", r.replace('/', " | ")));
    }
    s
}

#[test]
fn lib10_table_last_row_matches_current_versions() {
    assert_eq!(
        check(TABLE, env!("CARGO_PKG_VERSION"), cur()),
        Vec::<&str>::new()
    );
}

#[test]
fn lib10_positive_control_multi_row() {
    let tb = t(&["0.0.0/1.0", "0.1.0/1.1", "1.0.0/2.0"]);
    assert_eq!(check(&tb, "1.0.0", (2, 0)), Vec::<&str>::new());
}

#[test]
fn lib10_pv0_unreadable_tables() {
    for bad in [
        String::new(),
        format!("{SEP}\n| 0.0.0 | 1.0 |\n"),
        format!("{HEADER}\n{SEP}\n"),
        t(&["0.0.0/1"]),
        t(&["0.0.0-rc1/1.0"]),
        t(&["00.0.0/1.0"]),
        t(&["0.0.0/1.65536"]),
        t(&["0.0.0/1.0/3"]),
        format!("{HEADER}\n{SEP}\n|0.0.0|1.0|\n"),
        format!("{HEADER}\n{HEADER}\n{SEP}\n| 0.0.0 | 1.0 |\n"),
        format!("| 0.0.0 | 1.0 |\n{HEADER}\n{SEP}\n"),
        format!("{HEADER}\n| 0.0.0 | 1.0 |\n{SEP}\n"),
        format!("{SEP}\n{HEADER}\n| 0.0.0 | 1.0 |\n"),
    ] {
        assert_eq!(check(&bad, "0.0.0", (1, 0)), vec!["PV0"], "{bad}");
    }
}

#[test]
fn lib10_pv1_duplicate_and_reverse() {
    assert!(check(&t(&["0.1.0/1.0", "0.1.0/1.0"]), "0.1.0", (1, 0)).contains(&"PV1"));
    assert!(check(&t(&["0.2.0/1.0", "0.1.0/1.0"]), "0.1.0", (1, 0)).contains(&"PV1"));
}

#[test]
fn lib10_pv2_mismatch_with_package_version() {
    assert_eq!(check(TABLE, "9.9.9", cur()), vec!["PV2"]);
    assert_eq!(check(TABLE, "0.0.0-rc1", cur()), vec!["PV2"]);
}

#[test]
fn lib10_pv3_mismatch_with_current() {
    let (a, _) = cur();
    assert_eq!(
        check(TABLE, env!("CARGO_PKG_VERSION"), (a + 1, 0)),
        vec!["PV3"]
    );
}

#[test]
fn lib10_pv4_contract_version_must_not_decrease() {
    assert_eq!(
        check(&t(&["0.0.0/1.1", "0.1.0/1.0"]), "0.1.0", (1, 0)),
        vec!["PV4"]
    );
}

#[test]
fn lib10_pv5_contract_major_needs_package_major() {
    assert_eq!(
        check(&t(&["1.2.0/1.0", "1.3.0/2.0"]), "1.3.0", (2, 0)),
        vec!["PV5"]
    );
    assert!(check(&t(&["0.1.0/1.0", "0.2.0/2.0"]), "0.2.0", (2, 0)).is_empty());
}

#[test]
fn lib10_pv6_contract_minor_needs_package_minor() {
    assert_eq!(
        check(&t(&["1.0.0/1.0", "1.0.1/1.1"]), "1.0.1", (1, 1)),
        vec!["PV6"]
    );
    assert!(check(&t(&["1.0.0/1.0", "1.1.0/1.1"]), "1.1.0", (1, 1)).is_empty());
}
