//! 照合の試験（`AMTH-17`・`AMTH-18`・`AUDB-28`・`THRT-25`）。完全な鍵の形の固定の文字列は書かない。
//! 時間は測らない。定数時間の変異の検知は構造の走査で行う（許容値は測って決める持ち越し。追跡先 `TASK-766`・#5660）。

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::ct::ct_eq;
use super::expiry_tests::expiry;
use super::format_tests::Recording;
use super::memory_store::{Flaw, MemoryApiKeyStore};
use super::scope_tests::granted;
use super::store::*;
use super::store_contract_tests::run;
use super::verify::{ApiKeyVerifyError, verify_api_key};
use super::*;
use crate::db_contract::{PrincipalId, Recorded, StoreError};
use crate::ports::fixed::FixedRng;

assert_not_impl!(ApiKeyVerifyError: fmt::Pointer);
assert_not_impl!(ApiKeyVerifyError: From<SecretString>);
assert_not_impl!(ApiKeyVerifyError: From<String>);
assert_not_impl!(ApiKeyVerifyError: From<ApiKeyValue>);

pub(super) const EXP: i64 = 10_000;

pub(super) fn prefix() -> ApiKeyPrefix {
    ApiKeyPrefix::new("tstkey").unwrap()
}

fn owner() -> PrincipalId {
    PrincipalId::new(vec![1]).unwrap()
}

pub(super) fn mint(seed: u64) -> IssuedApiKey {
    issue(&prefix(), &FixedRng::new(seed), &Recording::new()).unwrap()
}

pub(super) fn put<S: ApiKeyStore>(s: &S, k: &IssuedApiKey, id: u8) {
    let new = NewApiKey::new(
        k,
        ApiKeyId::from_bytes([id; 16]),
        granted(owner(), ApiKeyScope::new(["read".to_owned()]).unwrap()),
        ApiKeyName::new("ci").unwrap(),
        expiry(0, EXP),
    );
    run(s.issue_api_key(new.into_recorded())).unwrap();
}

/// 平文を 1 回だけ取り出す（試験の中だけ）。
pub(super) fn plain(k: &mut IssuedApiKey) -> String {
    k.take_plaintext().unwrap().expose().to_owned()
}

pub(super) fn verify<S: ApiKeyStore>(
    s: &S,
    raw: &str,
    now: i64,
) -> Result<ApiKeyRecord, ApiKeyVerifyError> {
    run(verify_api_key(s, raw, &prefix(), &Recording::new(), now))
}

/// 引き当てと使用の記録の回数を数える包み。
struct Counting<S> {
    inner: S,
    lookups: AtomicUsize,
    uses: AtomicUsize,
}

impl<S> Counting<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            lookups: AtomicUsize::new(0),
            uses: AtomicUsize::new(0),
        }
    }
    fn lookups(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
    fn uses(&self) -> usize {
        self.uses.load(Ordering::SeqCst)
    }
}

// 試験専用の module の中だが、`make audit-ids` は別ファイルの cfg(test) を辿れないので項目にも付ける。
#[cfg(test)]
impl<S: ApiKeyStore> ApiKeyStore for Counting<S> {
    fn issue_api_key(
        &self,
        new: Recorded<NewApiKey<'_>>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.issue_api_key(new)
    }
    fn lookup_api_key(
        &self,
        hash: &ApiKeyHash,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<ApiKeyRecord>, StoreError>> + Send {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.inner.lookup_api_key(hash, now_ms)
    }
    fn revoke_api_key(
        &self,
        revocation: Recorded<ApiKeyRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_api_key(revocation)
    }
    fn list_api_keys(
        &self,
        owner: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ApiKeySummary>, StoreError>> + Send {
        self.inner.list_api_keys(owner)
    }
    fn record_api_key_use(
        &self,
        id: &ApiKeyId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.uses.fetch_add(1, Ordering::SeqCst);
        self.inner.record_api_key_use(id, now_ms)
    }
}

/// 全ての操作が成否不明の誤りを返すストア。
pub(super) struct Failing;

#[cfg(test)]
impl ApiKeyStore for Failing {
    async fn issue_api_key(&self, _: Recorded<NewApiKey<'_>>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn lookup_api_key(
        &self,
        _: &ApiKeyHash,
        _: i64,
    ) -> Result<Option<ApiKeyRecord>, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn revoke_api_key(&self, _: Recorded<ApiKeyRevocation>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn list_api_keys(&self, _: &PrincipalId) -> Result<Vec<ApiKeySummary>, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn record_api_key_use(&self, _: &ApiKeyId, _: i64) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

#[test]
fn amth17_issued_value_is_accepted_with_one_lookup() {
    let s = Counting::new(MemoryApiKeyStore::new());
    let mut k = mint(1);
    put(&s, &k, 7);
    let raw = plain(&mut k);
    let r = verify(&s, &raw, EXP - 1).unwrap();
    assert_eq!(r.id().as_bytes(), &[7; 16]);
    assert!(*r.owner() == owner());
    assert_eq!(s.lookups(), 1);
    assert_eq!(s.uses(), 0);
}

#[test]
fn amth18_format_and_checksum_errors_do_not_look_up() {
    let s = Counting::new(MemoryApiKeyStore::new());
    let mut k = mint(1);
    put(&s, &k, 7);
    let raw = plain(&mut k);
    assert_eq!(
        verify(&s, "short", 0).err(),
        Some(ApiKeyVerifyError::Format(ApiKeyFormatError::Shape))
    );
    assert_eq!(
        verify(&s, &raw[..raw.len() - 1], 0).err(),
        Some(ApiKeyVerifyError::Format(ApiKeyFormatError::Shape))
    );
    let at = raw.len() - CHECKSUM_CHARS;
    let swap = if raw.as_bytes()[at] == b'A' { "B" } else { "A" };
    let bad = format!("{}{}{}", &raw[..at], swap, &raw[at + 1..]);
    assert_eq!(
        verify(&s, &bad, 0).err(),
        Some(ApiKeyVerifyError::Format(ApiKeyFormatError::Checksum))
    );
    assert_eq!(s.lookups(), 0);
    // 陽性対照: 元の値は引き当てまで進む。
    assert!(verify(&s, &raw, EXP - 1).is_ok());
    assert_eq!(s.lookups(), 1);
}

#[test]
fn amth18_unknown_revoked_and_expired_are_not_accepted() {
    let s = MemoryApiKeyStore::new();
    let (mut a, mut b, mut c) = (mint(1), mint(2), mint(3));
    put(&s, &a, 1);
    put(&s, &c, 3);
    let (ra, rb, rc) = (plain(&mut a), plain(&mut b), plain(&mut c));
    assert_eq!(
        verify(&s, &rb, 0).err(),
        Some(ApiKeyVerifyError::NotAccepted)
    );
    for now in [EXP, EXP + 1] {
        assert_eq!(
            verify(&s, &ra, now).err(),
            Some(ApiKeyVerifyError::NotAccepted)
        );
    }
    assert!(verify(&s, &rc, EXP - 1).is_ok());
    let rev = ApiKeyRevocation::new(owner(), ApiKeyId::from_bytes([3; 16]), 5).into_recorded();
    run(s.revoke_api_key(rev)).unwrap();
    assert_eq!(
        verify(&s, &rc, EXP - 1).err(),
        Some(ApiKeyVerifyError::NotAccepted)
    );
}

#[test]
fn amth17_wrong_row_from_the_store_is_rejected_by_the_hash_comparison() {
    let s = MemoryApiKeyStore::with_flaw(Flaw::LooseLookup);
    let (mut a, mut b) = (mint(1), mint(2));
    put(&s, &a, 1);
    let (ra, rb) = (plain(&mut a), plain(&mut b));
    assert!(verify(&s, &ra, EXP - 1).is_ok());
    assert_eq!(
        verify(&s, &rb, EXP - 1).err(),
        Some(ApiKeyVerifyError::NotAccepted)
    );
}

#[test]
fn amth17_mismatching_stored_hash_is_rejected() {
    let s = MemoryApiKeyStore::with_flaw(Flaw::WrongStoredHash);
    let mut a = mint(1);
    put(&s, &a, 1);
    let ra = plain(&mut a);
    assert_eq!(
        verify(&s, &ra, EXP - 1).err(),
        Some(ApiKeyVerifyError::NotAccepted)
    );
}

#[test]
fn audb28_store_failure_is_never_accepted() {
    let mut a = mint(1);
    let ra = plain(&mut a);
    assert_eq!(
        verify(&Failing, &ra, 0).err(),
        Some(ApiKeyVerifyError::Store(StoreError::Unknown))
    );
}

#[test]
fn amth17_ct_eq_detects_every_single_bit_flip() {
    let base32: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(7));
    assert!(ct_eq(&base32, &base32));
    for byte in 0..32 {
        for bit in 0..8 {
            let mut o = base32;
            o[byte] ^= 1 << bit;
            assert!(!ct_eq(&base32, &o));
        }
    }
    let base6 = *b"abcdef";
    assert!(ct_eq(&base6, &base6));
    for byte in 0..6 {
        for bit in 0..8 {
            let mut o = base6;
            o[byte] ^= 1 << bit;
            assert!(!ct_eq(&base6, &o));
        }
    }
}

const CT_SRC: &str = include_str!("ct.rs");
const VERIFY_SRC: &str = include_str!("verify.rs");
const STORE_SRC: &str = include_str!("store.rs");
const REJECT_SRC: &str = include_str!("reject.rs");
const API_KEY_SRC: &str = include_str!("../api_key.rs");

/// `ct_eq` の本体に早期の脱出と短絡の比較が無く、比較を `subtle` の `ConstantTimeEq` に任せ、
/// 自作の比較（`black_box` の畳み込み）を持たなければ真（`DPOL-47`）。
/// 判定は部分一致の文字列走査で、トークンの解析ではない。
fn ct_body_is_clean(src: &str) -> bool {
    let Some(start) = src.find("fn ct_eq") else {
        return false;
    };
    let body = &src[start..];
    [
        "return",
        "break",
        "==",
        "!=",
        ".eq(",
        "starts_with",
        "&&",
        "||",
    ]
    .iter()
    .all(|w| !body.contains(w))
        && src.contains("use subtle::ConstantTimeEq;")
        && body.contains(".ct_eq(")
        && !src.contains("black_box")
}

/// 本番の部分（最初の `#[cfg(test)]` の手前）の、コメント行を除く行を部分一致で走査する。
/// `strict` が真なら `==`／`!=` を含む行が 1 行でもあれば偽。偽なら、そのうち
/// `expected`・`presented`・`stored`・`hash` のどれかを含む行だけを禁じる。
fn no_bytewise_compare(src: &str, strict: bool) -> bool {
    let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
    prod.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .filter(|l| l.contains("==") || l.contains("!="))
        .all(|l| {
            !strict
                && !["expected", "presented", "stored", "hash"]
                    .iter()
                    .any(|w| l.contains(w))
        })
}

#[test]
fn amth17_comparison_path_has_no_short_circuit() {
    assert!(ct_body_is_clean(CT_SRC));
    assert!(no_bytewise_compare(VERIFY_SRC, true));
    assert!(no_bytewise_compare(STORE_SRC, true));
    assert!(no_bytewise_compare(REJECT_SRC, true));
    assert!(no_bytewise_compare(API_KEY_SRC, false));
    assert!(STORE_SRC.contains("ct_eq(&self.0, presented.as_bytes())"));
}

#[test]
fn amth17_scan_detects_non_constant_time_mutants() {
    // 陽性対照: 走査が何も見ていない状態を防ぐ。
    let call = "bool::from(a.as_slice().ct_eq(b.as_slice()))";
    let early = CT_SRC.replacen(
        call,
        "if a != b { return false; }\n    bool::from(a.as_slice().ct_eq(b.as_slice()))",
        1,
    );
    assert_ne!(early, CT_SRC);
    assert!(!ct_body_is_clean(&early));
    let eq = CT_SRC.replacen(call, "a == b", 1);
    assert_ne!(eq, CT_SRC);
    assert!(!ct_body_is_clean(&eq));
    // 自作の比較に戻した形（subtle を使わず black_box で畳む）も検出する。
    let own = "use core::hint::black_box;\n\
        fn ct_eq<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {\n\
        let mut diff = 0u8;\n\
        for i in 0..N { diff = black_box(diff | (a[i] ^ b[i])); }\n\
        matches!(black_box(diff), 0) }";
    assert!(!ct_body_is_clean(own));
    let no_subtle = CT_SRC.replacen("use subtle::ConstantTimeEq;", "", 1);
    assert_ne!(no_subtle, CT_SRC);
    assert!(!ct_body_is_clean(&no_subtle));
    let cmp = "let ok = expected == presented;\n";
    assert!(!no_bytewise_compare(cmp, false));
}

#[test]
fn amth17_verify_rejects_expired_row_from_flawed_store() {
    // 期限の境界（now == 期限）を含めて返す欠陥のあるストアでも、照合側で拒否する。
    let s = MemoryApiKeyStore::with_flaw(Flaw::ExpiryInclusive);
    let mut k = mint(21);
    put(&s, &k, 1);
    let raw = plain(&mut k);
    assert!(verify(&s, &raw, EXP - 1).is_ok());
    assert!(matches!(
        verify(&s, &raw, EXP),
        Err(ApiKeyVerifyError::NotAccepted)
    ));
}

#[test]
fn amth18_verify_rejects_revoked_row_from_flawed_store() {
    // 失効を無視する欠陥のあるストアが失効済みの行を返しても、照合側で拒否する。
    let s = MemoryApiKeyStore::with_flaw(Flaw::RevokeIgnored);
    let mut k = mint(31);
    put(&s, &k, 1);
    let raw = plain(&mut k);
    assert!(verify(&s, &raw, EXP - 1).is_ok());
    let rev = ApiKeyRevocation::new(owner(), ApiKeyId::from_bytes([1; 16]), 5).into_recorded();
    run(s.revoke_api_key(rev)).unwrap();
    // 陽性対照: 欠陥が効いており、引き当ては失効済みの行を返す。
    let hash = checked_hash(&raw, &prefix(), &Recording::new()).unwrap();
    let row = run(s.lookup_api_key(&hash, EXP - 1)).unwrap().unwrap();
    assert!(row.is_revoked());
    assert_eq!(
        verify(&s, &raw, EXP - 1).err(),
        Some(ApiKeyVerifyError::NotAccepted)
    );
}

#[test]
fn thrt25_verify_error_text_is_fixed() {
    let mut k = mint(32);
    let raw = plain(&mut k);
    let pl = prefix().as_str().len();
    let random = &raw[pl + 1..pl + 6];
    let checksum = &raw[raw.len() - CHECKSUM_CHARS..];
    let cases = [
        (
            ApiKeyVerifyError::Format(ApiKeyFormatError::Shape),
            "malformed api key",
        ),
        (
            ApiKeyVerifyError::Format(ApiKeyFormatError::Checksum),
            "malformed api key",
        ),
        (ApiKeyVerifyError::NotAccepted, "api key not accepted"),
        (
            ApiKeyVerifyError::Store(StoreError::Unknown),
            "api key store failure",
        ),
    ];
    for (e, text) in cases {
        assert_eq!(format!("{e}"), text);
        let all = format!("{e:?}{e}");
        assert!(!all.contains(random));
        assert!(!all.contains(checksum));
    }
}

#[test]
fn amth17_scan_positive_controls_per_file() {
    // 走査が空にならない: 本番の部分に各ファイルの目印がある。
    for (src, mark) in [
        (VERIFY_SRC, "fn verify_api_key"),
        (STORE_SRC, "fn matches"),
        (API_KEY_SRC, "fn checked_hash"),
    ] {
        let prod = src.split("#[cfg(test)]").next().unwrap();
        assert!(prod.contains(mark));
    }
    // strict: 監視する語を含まない `==` の行も検出する。先頭に差し込み、走査の内に置く。
    for src in [VERIFY_SRC, STORE_SRC] {
        let mutant = format!("fn f(a: u8, b: u8) -> bool {{ let n = a == b; n }}\n{src}");
        assert_ne!(mutant, src);
        assert!(!no_bytewise_compare(&mutant, true));
    }
    // 非 strict: 監視する語を含む行は検出し、含まない行は通す。
    let bad = format!("fn f() {{ let ok = stored == presented; }}\n{API_KEY_SRC}");
    assert_ne!(bad, API_KEY_SRC);
    assert!(!no_bytewise_compare(&bad, false));
    let ok = format!("fn f(a: u8, b: u8) -> bool {{ a == b }}\n{API_KEY_SRC}");
    assert!(no_bytewise_compare(&ok, false));
}
