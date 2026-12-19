//! `sub` の形式条件の検査の試験（〔モック〕）。TASK-330 3/8。

use std::sync::Mutex;

use super::super::{SubMacPort, SubMacPortFailed, SubjectSector, derive_sub};
use super::*;
use crate::db_contract::PrincipalId;

/// 入力ごとに通し番号を振る単射の偽の口（暗号ではない）。
#[derive(Default)]
struct InjectivePort {
    seen: Mutex<Vec<Vec<u8>>>,
}

impl SubMacPort for InjectivePort {
    fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], SubMacPortFailed> {
        let mut seen = self.seen.lock().unwrap();
        let idx = match seen.iter().position(|s| s == input) {
            Some(i) => i,
            None => {
                seen.push(input.to_vec());
                seen.len() - 1
            }
        };
        let mut out = [0u8; 32];
        out[..8].copy_from_slice(&(idx as u64 + 1).to_be_bytes());
        Ok(out)
    }
}

fn limit(n: usize) -> SubLengthLimit {
    SubLengthLimit::new(n).expect("non-zero")
}

fn derived(client: &str, port: &InjectivePort) -> String {
    let p = PrincipalId::new(b"principal-1".to_vec()).unwrap();
    derive_sub(&p, &SubjectSector::ClientIdDeemed(client), port)
        .unwrap()
        .as_str()
        .to_owned()
}

#[test]
fn clm4_derived_sub_passes_at_its_own_length_and_fails_below() {
    // 前提: 導いた sub。操作: 上限を自分の長さ・長さ-1 にして検査。期待: 受理・TooLong。
    let port = InjectivePort::default();
    let sub = derived("svc-a", &port);
    assert_eq!(check_sub_format(Some(&sub), limit(sub.len())), Ok(()));
    assert_eq!(
        check_sub_format(Some(&sub), limit(sub.len() - 1)),
        Err(SubFormatViolation::TooLong)
    );
}

#[test]
fn clm4_absent_empty_and_non_ascii_are_rejected() {
    // 期待: 存在しない=Absent、空=Empty、非 ASCII=NonAscii。
    assert_eq!(
        check_sub_format(None, limit(10)),
        Err(SubFormatViolation::Absent)
    );
    assert_eq!(
        check_sub_format(Some(""), limit(10)),
        Err(SubFormatViolation::Empty)
    );
    assert_eq!(
        check_sub_format(Some("caf\u{e9}"), limit(10)),
        Err(SubFormatViolation::NonAscii)
    );
}

#[test]
fn clm4_violations_are_reported_in_fixed_order() {
    // 上限を超える非 ASCII は NonAscii。空はどの上限でも Empty。
    assert_eq!(
        check_sub_format(Some("\u{e9}\u{e9}\u{e9}\u{e9}"), limit(1)),
        Err(SubFormatViolation::NonAscii)
    );
    assert_eq!(
        check_sub_format(Some(""), limit(1)),
        Err(SubFormatViolation::Empty)
    );
}

#[test]
fn zero_limit_is_not_constructible() {
    assert!(SubLengthLimit::new(0).is_none());
}

#[test]
fn ascii_symbols_outside_base64url_are_accepted_when_within_limit() {
    // 文字種の絞り込みは CLM-9・TASK-331 の範囲で、ここでは字義どおり ASCII のみを見る。
    assert_eq!(check_sub_format(Some("a.b"), limit(3)), Ok(()));
}

#[test]
fn violation_debug_does_not_expose_the_checked_value() {
    let secret = "caf\u{e9}-marker-value";
    let err = check_sub_format(Some(secret), limit(100)).unwrap_err();
    let shown = format!("{err:?} {:?}", limit(100));
    assert!(!shown.contains("marker"));
    assert!(!shown.contains("100"));
}

#[test]
fn clm4_three_deemed_clients_all_pass_at_derived_length() {
    // 4/8（#474）の前段の小さな確認。件数を数える本体は #474。
    let port = InjectivePort::default();
    for c in ["svc-a", "svc-b", "svc-c"] {
        let sub = derived(c, &port);
        assert_eq!(check_sub_format(Some(&sub), limit(sub.len())), Ok(()));
    }
}
