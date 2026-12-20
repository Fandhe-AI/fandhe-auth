//! scope の付与の規則の試験（`OCL-11`・`OPRV-11`・`OPRV-12`。TASK-300 の #427）。期待はリテラルで持つ。

use super::ScopeRejection::{EmptyRequest, InvalidResult, NotRegistered};
use super::{check_registered, grant_scope};
use crate::client_registry::tests::base;
use crate::client_registry::{ClientRegistration, ClientType};
use crate::db_contract::AuthCodeScope;

fn reg(default: &[&str], grantable: &[&str]) -> ClientRegistration {
    let mut r = base("a", ClientType::Public);
    r.default_scopes = default.iter().map(|s| (*s).to_owned()).collect();
    r.grantable_scopes = grantable.iter().map(|s| (*s).to_owned()).collect();
    r
}

fn v(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn tokens(s: &AuthCodeScope) -> Vec<&str> {
    s.iter().collect()
}

#[test]
fn ocl11_omitted_scope_is_exactly_default() {
    let r = reg(&["openid", "email"], &["profile"]);
    let got = grant_scope(&r, None).unwrap();
    assert_eq!(tokens(&got), ["email", "openid"]);
}

#[test]
fn ocl11_explicit_is_default_union_explicit() {
    let r = reg(&["openid"], &["profile", "email"]);
    let cases: [(&[&str], &[&str]); 3] = [
        (&["profile"], &["openid", "profile"]),
        (&["openid"], &["openid"]),
        (
            &["email", "profile", "openid"],
            &["email", "openid", "profile"],
        ),
    ];
    for (req, want) in cases {
        let got = grant_scope(&r, Some(&v(req))).unwrap();
        assert_eq!(tokens(&got), want, "{req:?}");
    }
}

#[test]
fn ocl11_order_and_duplicates_do_not_change_result() {
    let r = reg(&["openid"], &["profile", "email"]);
    let a = grant_scope(&r, Some(&v(&["profile", "email"]))).unwrap();
    let b = grant_scope(&r, Some(&v(&["email", "profile", "email", "profile"]))).unwrap();
    assert_eq!(a, b);
}

#[test]
fn ocl11_unregistered_token_rejects_without_partial_grant() {
    let r = reg(&["openid"], &["profile"]);
    for req in [
        &["admin", "profile"][..],
        &["profile", "admin", "openid"][..],
        &["openid", "profile", "admin"][..],
        &["admin"][..],
    ] {
        assert_eq!(
            grant_scope(&r, Some(&v(req))).unwrap_err(),
            NotRegistered,
            "{req:?}"
        );
    }
}

#[test]
fn ocl11_check_registered_for_token_and_refresh() {
    let r = reg(&["openid"], &["profile"]);
    assert_eq!(check_registered(&r, &v(&["profile"])), Ok(()));
    assert_eq!(check_registered(&r, &v(&["openid", "profile"])), Ok(()));
    assert_eq!(
        check_registered(&r, &v(&["profile", "admin"])),
        Err(NotRegistered)
    );
}

#[test]
fn ocl11_empty_explicit_is_rejected() {
    let r = reg(&["openid"], &["profile"]);
    assert_eq!(grant_scope(&r, Some(&[])).unwrap_err(), EmptyRequest);
    // token・refresh の経路で直接呼んでも空は拒否する（fail-closed）
    assert_eq!(check_registered(&r, &[]), Err(EmptyRequest));
}

#[test]
fn ocl11_empty_default_with_omitted_scope_is_rejected() {
    let r = reg(&[], &["profile"]);
    assert_eq!(grant_scope(&r, None).unwrap_err(), InvalidResult);
}

#[test]
fn ocl11_out_of_range_character_in_registration_is_not_issued() {
    let r = reg(&["open id"], &["profile"]);
    assert_eq!(grant_scope(&r, None).unwrap_err(), InvalidResult);
    assert_eq!(
        grant_scope(&r, Some(&v(&["profile"]))).unwrap_err(),
        InvalidResult
    );
}

#[test]
fn ocl11_rejection_debug_carries_no_request_value() {
    let r = reg(&["openid"], &[]);
    let e = grant_scope(&r, Some(&v(&["secret_looking_scope"]))).unwrap_err();
    assert_eq!(format!("{e:?}"), "NotRegistered");
}

// ---- 省略した要求の 300 件（OCL-11 の (ア)・OPRV-12 の (a)。TASK-300 の #428）----

type Grant =
    fn(&ClientRegistration, Option<&[String]>) -> Result<AuthCodeScope, super::ScopeRejection>;

/// 試験の登録。id・種別・既定・追加可能だけを変え、他の欄は `base` のまま。
fn reg_of(id: &str, ty: ClientType, default: &[&str], grantable: &[&str]) -> ClientRegistration {
    let mut r = base(id, ty);
    r.default_scopes = default.iter().map(|s| (*s).to_owned()).collect();
    r.grantable_scopes = grantable.iter().map(|s| (*s).to_owned()).collect();
    r
}

/// 3 クライアント（登録・期待。期待はリテラル）。追加可能が既定と重なる・重ならない形を混ぜる。
fn three_clients() -> Vec<(ClientRegistration, &'static [&'static str])> {
    vec![
        (
            reg_of("a", ClientType::Public, &["openid"], &["profile", "email"]),
            &["openid"],
        ),
        (
            reg_of(
                "b",
                ClientType::Confidential,
                &["openid", "email"],
                &["profile", "phone"],
            ),
            &["email", "openid"],
        ),
        (
            reg_of(
                "c",
                ClientType::Confidential,
                &["openid", "profile", "email"],
                &["openid", "address"],
            ),
            &["email", "openid", "profile"],
        ),
    ]
}

/// 省略の要求を `n` 回送り、(試行数, 不一致数, 失敗数) を返す。
fn count_omitted(
    reg: &ClientRegistration,
    want: &[&str],
    n: usize,
    grant: Grant,
) -> (usize, usize, usize) {
    let (mut tried, mut mismatch, mut failure) = (0, 0, 0);
    for _ in 0..n {
        tried += 1;
        match grant(reg, None) {
            Ok(got) if tokens(&got) == want => {}
            Ok(_) => mismatch += 1,
            Err(_) => failure += 1,
        }
    }
    (tried, mismatch, failure)
}

fn run_all(grant: Grant) -> (usize, usize, usize) {
    three_clients()
        .iter()
        .map(|(r, want)| count_omitted(r, want, 100, grant))
        .fold((0, 0, 0), |a, b| (a.0 + b.0, a.1 + b.1, a.2 + b.2))
}

/// `OCL-11` の (ア)・`OPRV-12` の (a): 省略した 300 件（3 クライアント × 100 件）が登録の既定とちょうど一致する。
/// 判定関数の段の確認で、発行の経路への結線は TODO(#2937)。`OCL-11` を満たしたことを意味しない（`ACPT-7`）。
#[test]
fn ocl11_omitted_scope_300_requests_exactly_default() {
    assert_eq!(run_all(grant_scope), (300, 0, 0));
}

/// 数える部分の検出力: 壊れた付与で不一致・失敗が数えられる。
#[test]
fn ocl11_omitted_scope_count_detects_broken_grants() {
    let union: Grant = |r, _| {
        let all: Vec<String> = r
            .default_scopes
            .iter()
            .chain(r.grantable_scopes.iter())
            .cloned()
            .collect();
        AuthCodeScope::new(all).ok_or(InvalidResult)
    };
    assert_eq!(run_all(union), (300, 300, 0));

    let drop_one: Grant = |r, _| {
        let kept: Vec<String> = r.default_scopes.iter().skip(1).cloned().collect();
        AuthCodeScope::new(kept).ok_or(InvalidResult)
    };
    // 既定が 1 要素の a は空になり失敗、2 要素以上の b・c は不一致
    assert_eq!(run_all(drop_one), (300, 200, 100));

    let always_err: Grant = |_, _| Err(InvalidResult);
    assert_eq!(run_all(always_err), (300, 0, 300));
}

// ---- 明示した要求の 300 件（OCL-11 の (イ)・OPRV-12 の (b)。TASK-300 の #429）----

type Variants = [&'static [&'static str]; 5];

/// `three_clients()` の登録ごとの 5 通りの明示（順序・重複・既定との組み合わせ）と期待（リテラル）。
fn explicit_variants() -> Vec<(ClientRegistration, Variants, &'static [&'static str])> {
    let regs: Vec<ClientRegistration> = three_clients().into_iter().map(|(r, _)| r).collect();
    let [a, b, c]: [ClientRegistration; 3] = regs.try_into().unwrap();
    vec![
        (
            a,
            [
                &["profile"],
                &["openid", "profile"],
                &["profile", "openid"],
                &["openid", "profile", "profile"],
                &["openid", "profile", "openid"],
            ],
            &["openid", "profile"],
        ),
        (
            b,
            [
                &["phone"],
                &["openid", "phone"],
                &["phone", "openid"],
                &["openid", "phone", "phone"],
                &["email", "phone", "openid"],
            ],
            &["email", "openid", "phone"],
        ),
        (
            c,
            [
                &["address"],
                &["openid", "address"],
                &["address", "openid"],
                &["openid", "address", "address"],
                &["profile", "email", "address", "openid"],
            ],
            &["address", "email", "openid", "profile"],
        ),
    ]
}

/// 明示の要求を `n` 回、変種を巡回して送り、(試行数, 不一致数, 失敗数, 変種ごとの回数) を返す。
fn count_explicit(
    reg: &ClientRegistration,
    variants: &Variants,
    want: &[&str],
    n: usize,
    grant: Grant,
) -> (usize, usize, usize, [usize; 5]) {
    let (mut tried, mut mismatch, mut failure, mut per) = (0, 0, 0, [0; 5]);
    for i in 0..n {
        tried += 1;
        per[i % 5] += 1;
        match grant(reg, Some(&v(variants[i % 5]))) {
            Ok(got) if tokens(&got) == want => {}
            Ok(_) => mismatch += 1,
            Err(_) => failure += 1,
        }
    }
    (tried, mismatch, failure, per)
}

fn run_all_explicit(grant: Grant) -> (usize, usize, usize) {
    explicit_variants()
        .iter()
        .map(|(r, vs, want)| {
            let (t, m, f, per) = count_explicit(r, vs, want, 100, grant);
            assert_eq!(per, [20; 5]);
            (t, m, f)
        })
        .fold((0, 0, 0), |a, b| (a.0 + b.0, a.1 + b.1, a.2 + b.2))
}

/// `OCL-11` の (イ)・`OPRV-12` の (b): 明示した 300 件（3 クライアント × 100 件）が「既定 ∪ 明示」とちょうど一致する。
/// 判定関数の段の確認で、発行の経路への結線は TODO(#2937)。`OCL-11` を満たしたことを意味しない（`ACPT-7`）。
#[test]
fn ocl11_explicit_scope_300_requests_exactly_default_union_explicit() {
    assert_eq!(run_all_explicit(grant_scope), (300, 0, 0));
}

/// 巡回の表が縮退していない: 変種が互いに異なり、既定を含まない変種があり、全て登録の範囲内。
#[test]
fn ocl11_explicit_variants_are_distinct_and_registered() {
    for (r, vs, _) in explicit_variants() {
        for (i, x) in vs.iter().enumerate() {
            assert!(
                vs.iter().skip(i + 1).all(|y| x != y),
                "{x:?} が重複している"
            );
            assert_eq!(check_registered(&r, &v(x)), Ok(()), "{x:?}");
        }
        assert!(
            vs.iter()
                .any(|x| x.iter().all(|t| !r.default_scopes.iter().any(|d| d == t))),
            "既定を含まない変種が無い"
        );
    }
}

/// 数える部分の検出力: 壊れた付与で不一致・失敗が数えられる。
#[test]
fn ocl11_explicit_scope_count_detects_broken_grants() {
    let ignore_explicit: Grant = |r, _| grant_scope(r, None);
    assert_eq!(run_all_explicit(ignore_explicit), (300, 300, 0));

    let explicit_only: Grant = |_, e| AuthCodeScope::new(e.unwrap().to_vec()).ok_or(InvalidResult);
    assert_eq!(run_all_explicit(explicit_only), (300, 180, 0));

    let all_grantable: Grant = |r, _| {
        let all: Vec<String> = r
            .default_scopes
            .iter()
            .chain(r.grantable_scopes.iter())
            .cloned()
            .collect();
        AuthCodeScope::new(all).ok_or(InvalidResult)
    };
    assert_eq!(run_all_explicit(all_grantable), (300, 200, 0));

    let always_err: Grant = |_, _| Err(InvalidResult);
    assert_eq!(run_all_explicit(always_err), (300, 0, 300));
}
