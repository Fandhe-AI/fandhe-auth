//! 外向きの拒否の試験（`AMTH-18`・`THRT-25`）。完全な鍵の形の固定の文字列は書かない。

use super::memory_store::{Flaw, MemoryApiKeyStore};
use super::reject::ApiKeyRejected;
use super::scope::ScopeRefusal;
use super::store::*;
use super::verify::ApiKeyVerifyError;
use super::verify_tests::{EXP, Failing, mint, plain, prefix, put, verify};
use super::*;
use crate::db_contract::StoreError;
use crate::host_authorizer::AdminDenyReason;

assert_not_impl!(ApiKeyRejected: PartialEq);
assert_not_impl!(ApiKeyRejected: Eq);
assert_not_impl!(ApiKeyRejected: core::hash::Hash);
assert_not_impl!(ApiKeyRejected: Default);
assert_not_impl!(ApiKeyRejected: From<ApiKeyVerifyError>);
assert_not_impl!(ApiKeyRejected: core::str::FromStr);
assert_not_impl!(ApiKeyRejected: fmt::Pointer);

fn _send_sync_static<T: Send + Sync + 'static>() {}
const _: fn() = _send_sync_static::<ApiKeyRejected>;

/// 本物の照合の経路で作った失敗を、外向きの値にして返す。
fn real_failures() -> Vec<(ApiKeyRejected, Vec<String>)> {
    let mut out = Vec::new();
    let mut push = |e: ApiKeyVerifyError, shown: &[&str]| {
        out.push((e.fold(), shown.iter().map(|s| (*s).to_owned()).collect()));
    };

    let s = MemoryApiKeyStore::new();
    let (mut a, mut b, mut c) = (mint(1), mint(2), mint(3));
    put(&s, &a, 1);
    put(&s, &c, 3);
    let (ra, rb, rc) = (plain(&mut a), plain(&mut b), plain(&mut c));
    let shown = [ra.as_str(), rb.as_str(), rc.as_str()];

    // 形の誤り
    push(verify(&s, "short", 0).unwrap_err(), &shown);
    push(verify(&s, &ra[1..], 0).unwrap_err(), &shown);
    // チェックサムの不一致（乱数部の先頭 1 文字を変える。チェックサムは古いまま）
    let j = prefix().as_str().len() + 1;
    let flip = if ra.as_bytes()[j] == b'A' { "B" } else { "A" };
    let bad = format!("{}{}{}", &ra[..j], flip, &ra[j + 1..]);
    push(verify(&s, &bad, 0).unwrap_err(), &shown);
    // 未登録・期限切れ
    push(verify(&s, &rb, 0).unwrap_err(), &shown);
    for now in [EXP, EXP + 1] {
        push(verify(&s, &ra, now).unwrap_err(), &shown);
    }
    // 失効
    let rev = ApiKeyRevocation::new(owner_id(), ApiKeyId::from_bytes([3; 16]), 5).into_recorded();
    super::store_contract_tests::run(s.revoke_api_key(rev)).unwrap();
    push(verify(&s, &rc, EXP - 1).unwrap_err(), &shown);

    // 欠陥のあるストア
    let w = MemoryApiKeyStore::with_flaw(Flaw::WrongStoredHash);
    let mut d = mint(4);
    put(&w, &d, 4);
    let rd = plain(&mut d);
    push(verify(&w, &rd, EXP - 1).unwrap_err(), &[rd.as_str()]);
    let l = MemoryApiKeyStore::with_flaw(Flaw::LooseLookup);
    let mut e = mint(5);
    let mut f = mint(6);
    put(&l, &e, 5);
    let (re, rf) = (plain(&mut e), plain(&mut f));
    push(
        verify(&l, &rf, EXP - 1).unwrap_err(),
        &[re.as_str(), rf.as_str()],
    );

    // ストアの誤り
    push(verify(&Failing, &ra, 0).unwrap_err(), &shown);
    out
}

fn owner_id() -> crate::db_contract::PrincipalId {
    crate::db_contract::PrincipalId::new(vec![1]).unwrap()
}

const INTERNAL_NAMES: [&str; 7] = [
    "Format",
    "Shape",
    "Checksum",
    "NotAccepted",
    "Store",
    "Unknown",
    "Scope",
];

#[test]
fn amth18_every_rejection_has_the_same_outward_form() {
    let all = real_failures();
    assert!(all.len() >= 10);
    let first = &all[0].0;
    let (d0, g0, p0) = (
        first.to_string(),
        format!("{first:?}"),
        format!("{first:#?}"),
    );
    for (r, shown) in &all {
        assert_eq!(r.to_string(), d0);
        assert_eq!(format!("{r:?}"), g0);
        assert_eq!(format!("{r:#?}"), p0);
        for text in [r.to_string(), format!("{r:?}"), format!("{r:#?}")] {
            for n in INTERNAL_NAMES {
                assert!(!text.contains(n), "{n} leaked");
            }
            for v in shown {
                assert!(!text.contains(v.as_str()));
            }
            assert!(!text.contains(prefix().as_str()));
        }
        assert!(std::error::Error::source(r).is_none());
    }
}

#[test]
fn amth18_internal_reasons_stay_distinct() {
    let all = real_failures();
    let mut kinds = Vec::new();
    let mut displays = Vec::new();
    for (r, _) in &all {
        let k = match r.reason() {
            ApiKeyVerifyError::Format(ApiKeyFormatError::Shape) => 0,
            ApiKeyVerifyError::Format(ApiKeyFormatError::Checksum) => 1,
            ApiKeyVerifyError::NotAccepted => 2,
            ApiKeyVerifyError::Store(_) => 3,
            ApiKeyVerifyError::Scope(_) => 4,
        };
        if !kinds.contains(&k) {
            kinds.push(k);
        }
        let d = r.reason().to_string();
        if !displays.contains(&d) {
            displays.push(d);
        }
    }
    assert_eq!(kinds.len(), 4);
    assert!(displays.len() > 1);
}

#[test]
fn amth18_fold_covers_every_internal_variant() {
    let all = [
        ApiKeyVerifyError::Format(ApiKeyFormatError::Shape),
        ApiKeyVerifyError::Format(ApiKeyFormatError::Checksum),
        ApiKeyVerifyError::NotAccepted,
        ApiKeyVerifyError::Store(StoreError::Unknown),
        ApiKeyVerifyError::Store(StoreError::Retryable),
        ApiKeyVerifyError::Scope(ScopeRefusal::NotInKey),
        ApiKeyVerifyError::Scope(ScopeRefusal::Host(AdminDenyReason::Denied)),
    ];
    let texts: Vec<String> = all.iter().map(|e| e.fold().to_string()).collect();
    assert!(texts.iter().all(|t| *t == texts[0]));
    for e in all {
        assert_eq!(e.fold().reason(), e);
    }
}
