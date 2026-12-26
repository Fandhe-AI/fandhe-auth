//! 下流の受け入れ試験の負の入力の一覧（`downstream_negative_cases.txt`。TASK-371・SIGN-48）の形と網羅の検査。
//! ここでは検証部に流さない（流すのは `downstream_negative_run`）。合格しても SIGN-48 を満たしたことにしない（ACPT-7）。
//! 失敗の表示に出るのは、一覧の綴り（case id・spec ID・種別・理由）と行番号・件数だけ。

use std::collections::BTreeSet;

use super::*;

const TABLE: &str = include_str!("downstream_negative_cases.txt");

/// 1 区画（区分 × 検証側の種別 × 方式）の件数の初期値。
/// PoC の水準で要件の値ではなく、`TASK-125` が流し直す。
pub(super) const PER_CELL: usize = 100;

const KIND_NAMES: [&str; 3] = ["id", "access", "logout"];

pub(super) struct Row {
    pub(super) case_id: &'static str,
    spec_id: &'static str,
    pub(super) from: &'static str,
    pub(super) to: &'static str,
    pub(super) reasons: &'static str,
}

/// 一覧を読む。列の数・種別の綴り・`each` の片側だけの使用は読み飛ばさず失敗にする。
pub(super) fn rows() -> Vec<Row> {
    TABLE
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .map(|(n, line)| {
            let cols: Vec<&str> = line.split(' ').collect();
            let [case_id, spec_id, from, to, reasons] = cols[..] else {
                panic!("line {}: bad column count", n + 1);
            };
            let known = |k: &str| k == "each" || KIND_NAMES.contains(&k);
            assert!(known(from) && known(to), "line {}: unknown kind", n + 1);
            assert!(
                (from == "each") == (to == "each"),
                "line {}: one-sided each",
                n + 1
            );
            Row {
                case_id,
                spec_id,
                from,
                to,
                reasons,
            }
        })
        .collect()
}

/// 異なる種別の順序対の 6 通り。
fn ordered_pairs() -> BTreeSet<(&'static str, &'static str)> {
    KIND_NAMES
        .iter()
        .flat_map(|&from| KIND_NAMES.iter().map(move |&to| (from, to)))
        .filter(|(from, to)| from != to)
        .collect()
}

#[test]
fn sign5_ten_categories_are_listed_with_reasons() {
    let listed: Vec<(&str, &str)> = rows()
        .iter()
        .filter(|r| r.spec_id == "SIGN-5")
        .inspect(|r| assert!(r.from == "each", "{}: must cover every kind", r.case_id))
        .map(|r| (r.case_id, r.reasons))
        .collect();
    let want = BTreeSet::from([
        ("alg_none", "alg_not_allowed"),
        ("alg_hs256", "alg_not_allowed"),
        ("alg_rewritten", "alg_not_allowed"),
        ("alg_outside_allowlist", "alg_not_allowed"),
        ("key_alg_mismatch", "key_alg_mismatch"),
        ("unknown_kid", "unknown_kid"),
        ("foreign_signature", "bad_signature"),
        ("iss_mismatch", "iss_mismatch"),
        ("aud_mismatch", "aud_mismatch"),
        ("expired_past", "expired"),
    ]);
    assert_eq!(listed.len(), want.len());
    assert_eq!(listed.into_iter().collect::<BTreeSet<_>>(), want);
}

#[test]
fn sign17_exp_boundary_is_listed() {
    let listed: Vec<_> = rows()
        .iter()
        .filter(|r| r.spec_id == "SIGN-17")
        .map(|r| (r.case_id, r.from, r.to, r.reasons))
        .collect();
    assert_eq!(listed, [("exp_equal_now", "each", "each", "expired")]);
}

#[test]
fn sign10_six_typ_directions_are_listed() {
    let rows = rows();
    let typ: Vec<&Row> = rows.iter().filter(|r| r.spec_id == "SIGN-10").collect();
    for r in &typ {
        assert_eq!(r.case_id, format!("typ_{}_to_{}", r.from, r.to));
        assert_eq!(r.reasons, "typ_mismatch", "{}", r.case_id);
    }
    assert_eq!(typ.len(), 6);
    let listed: BTreeSet<_> = typ.iter().map(|r| (r.from, r.to)).collect();
    assert_eq!(listed, ordered_pairs());
}

#[test]
fn sign11_claim_shape_directions_are_listed() {
    let rows = rows();
    let shape: Vec<&Row> = rows
        .iter()
        .filter(|r| r.case_id.starts_with("shape_"))
        .collect();
    for r in &shape {
        assert_eq!(r.case_id, format!("shape_{}_to_{}", r.from, r.to));
        let want_id = if r.to == "access" {
            "SIGN-11"
        } else {
            "SIGN-12"
        };
        assert_eq!(r.spec_id, want_id, "{}", r.case_id);
        assert_eq!(r.reasons, "forbidden_claim|missing_claim", "{}", r.case_id);
    }
    assert_eq!(shape.len(), 6);
    let listed: BTreeSet<_> = shape.iter().map(|r| (r.from, r.to)).collect();
    assert_eq!(listed, ordered_pairs());
}

#[test]
fn case_ids_are_unique_and_reasons_are_known() {
    let known = [
        Rejection::TooLong,
        Rejection::Malformed,
        Rejection::AlgNotAllowed,
        Rejection::MissingKid,
        Rejection::UnknownKid,
        Rejection::KeyAlgMismatch,
        Rejection::TypMismatch,
        Rejection::BadSignature,
        Rejection::IssMismatch,
        Rejection::AudMismatch,
        Rejection::Expired,
        Rejection::NotYetValid,
        Rejection::IssuedInFuture,
        Rejection::MissingClaim,
        Rejection::ForbiddenClaim,
    ]
    .map(Rejection::as_str);
    let rows = rows();
    assert_eq!(rows.len(), 23);
    let mut ids = BTreeSet::new();
    for r in &rows {
        assert!(ids.insert(r.case_id), "{}: duplicate case id", r.case_id);
        for reason in r.reasons.split('|') {
            assert!(known.contains(&reason), "{}: unknown reason", r.case_id);
        }
    }
}

#[test]
fn initial_counts_match_cells() {
    let cells: usize = rows()
        .iter()
        .map(|r| {
            let kinds = if r.to == "each" { KINDS.len() } else { 1 };
            kinds * ALGS.len()
        })
        .sum();
    assert_eq!(cells, 90);
    assert_eq!(cells * PER_CELL, 9_000);
}
