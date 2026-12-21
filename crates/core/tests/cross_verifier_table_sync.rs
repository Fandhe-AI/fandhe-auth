//! 検証部の間の対照表の同期（TASK-353 の 8/8・SIGN-5・SIGN-17）。core と client の 2 つの表がバイト単位で同一で、
//! 形が正しいことを確かめる。各 crate の試験が自分の表との一致を確かめるので、同一の表を介して判定が揃う。
//! 読めないときは失敗にする。失敗の表示はパスと行番号だけ。

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn read(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    fs::read_to_string(&path).unwrap_or_else(|_| panic!("unreadable table: {rel}"))
}

const CORE: &str = "src/jws_verify/cross_verifier_cases.txt";
const CLIENT: &str = "../client/src/thin_verifier/tests/cross_verifier_cases.txt";
const REASONS: [&str; 8] = [
    "accept",
    "alg_not_allowed",
    "malformed",
    "unknown_kid",
    "key_alg_mismatch",
    "bad_signature",
    "iss_mismatch",
    "aud_mismatch",
];

#[test]
fn tables_are_byte_identical_and_well_formed() {
    let (core, client) = (read(CORE), read(CLIENT));
    assert!(core == client, "core and client tables differ");
    let mut ids = BTreeSet::new();
    let mut rows = 0;
    for (n, line) in core.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (id, want) = line
            .split_once(' ')
            .unwrap_or_else(|| panic!("{CORE}:{}: bad row", n + 1));
        assert!(
            !want.contains(' ') && (REASONS.contains(&want) || want == "expired"),
            "{CORE}:{}: bad expectation",
            n + 1
        );
        assert!(ids.insert(id), "{CORE}:{}: duplicate case id", n + 1);
        rows += 1;
    }
    assert_eq!(rows, 13);
}
