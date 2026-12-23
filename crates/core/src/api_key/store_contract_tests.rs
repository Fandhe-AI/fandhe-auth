//! `ApiKeyStore` の契約テスト（TASK-766 6/10）。実装を差し替えて同じ検査を流せる形にする。
//! 根拠: AUDB-77・AUDB-16・AUDB-6・AUDB-28・AMTH-16・AMTH-17・AMTH-20・SESS-29・HOST-11・SECR-23・DPOL-31。
//!
//! 検査関数は保存先を作るファクトリを受け、違反は種別だけを返す（値・ハッシュ・ID を持たない）。
//! 変異は試験の中だけに置き、feature・環境変数では有効にしない（DPOL-31）。回数は PoC の値で要件の値ではない。
//! 限界: プロセス内の同時実行だけを見る。別インスタンス・別プロセスの可視性と〔実機〕の確認は含まない（ACPT-7）。
//! 拒否の種類（失効は `AlreadyConsumed`・使用の記録は `Expired`）と一覧に失効済みを出さないことは仮置きの固定で、人の確認待ち。
//! 平文の走査は 7 形（`plaintext_scan`）。

use std::future::Future;
use std::pin::pin;
use std::sync::{Barrier, Mutex};
use std::task::{Context, Waker};

use fandhe_auth_secret::SecretString;

use super::expiry_tests::expiry;
use super::format_tests::Recording;
use super::memory_store::{Flaw, MemoryApiKeyStore};
use super::plaintext_scan::{self as scan, Form};
use super::scope_tests::granted;
use super::store::*;
use super::{ApiKeyPrefix, IssuedApiKey, issue};
use crate::db_contract::{ChangeKind, PrincipalId, Recorded, Rejection, StoreError};
use crate::ports::fixed::FixedRng;

/// 同時に失効する件数・繰り返し・他の本人の試行の回数（PoC の値）。
const CONCURRENT: usize = 64;
const ROUNDS: usize = 5;
const ATTEMPTS: usize = 100;

const EXP: i64 = 10_000;
/// 期限の置き方（過去側・近傍・未来側）。`flow_store_contract_tests` と同じ値（AUDB-16）。
const PLACEMENTS: [i64; 3] = [1_000_000_000, 1_700_000_000_000, 4_102_444_800_000];

/// 契約のケース ID。流した ID の列とこの表が一致しなければ失敗（0 件を合格と読まない。AUDB-6）。
const CASES: [&str; 13] = [
    "AUDB-77/roundtrip",
    "AUDB-77/unknown",
    "AUDB-77/no-overwrite",
    "AUDB-77/boundary",
    "AUDB-77/time-placement",
    "AUDB-77/revoke-immediate",
    "AUDB-77/other-owner",
    "AUDB-77/list",
    "AUDB-77/last-used",
    "AUDB-77/records",
    "AUDB-77/keys-independent",
    "AUDB-77/at-rest-scan",
    "AUDB-77/concurrent-revoke",
];

/// 契約の違反。種別だけを持つ（SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Violation {
    StoreFailed,
    RoundtripMismatch,
    StoredHashMismatch,
    UnknownFound,
    Overwritten,
    ExpiredBoundary,
    RevokedAccepted,
    NotMonotonic,
    OtherOwnerRevoked,
    OtherOwnerListed,
    ListMismatch,
    LastUsedRegressed,
    RecordMismatch,
    KeysNotIndependent,
    MultipleWinners,
    NoWinner,
    WrongLoserRejection,
    PlaintextAtRest,
    ScanBlind,
}

/// 保存した全ての値のバイト列と記録の種別を見る試験専用の口。`ApiKeyStore` は広げない（AUDB-1・AUDB-3）。
trait AtRest {
    fn dump(&self) -> Vec<Vec<u8>>;
    fn change_kinds(&self) -> Vec<ChangeKind>;
    /// 変異を差し込むためだけの口。参照の実装は何もしない。
    fn tap_plaintext(&self, _plain: &SecretString) {}
}

impl AtRest for MemoryApiKeyStore {
    fn dump(&self) -> Vec<Vec<u8>> {
        self.dump_rows()
    }
    fn change_kinds(&self) -> Vec<ChangeKind> {
        MemoryApiKeyStore::change_kinds(self)
    }
}

pub(super) fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn ensure(ok: bool, v: Violation) -> Result<(), Violation> {
    if ok { Ok(()) } else { Err(v) }
}

fn owner(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n]).unwrap()
}

fn scope(items: &[&str]) -> ApiKeyScope {
    ApiKeyScope::new(items.iter().map(|s| (*s).to_owned())).unwrap()
}

/// 実行時に値を発行する道具（完全な鍵の形の固定の文字列は書かない）。
struct Kit {
    sha: Recording,
    rng: FixedRng,
    prefix: ApiKeyPrefix,
}

impl Kit {
    fn new() -> Self {
        Self {
            sha: Recording::new(),
            rng: FixedRng::new(1),
            prefix: ApiKeyPrefix::new("tstkey").unwrap(),
        }
    }
    fn mint(&self) -> IssuedApiKey {
        issue(&self.prefix, &self.rng, &self.sha).unwrap()
    }
}

fn id_of(n: u8) -> ApiKeyId {
    ApiKeyId::from_bytes([n; 16])
}

fn put<S: ApiKeyStore>(
    s: &S,
    k: &IssuedApiKey,
    id: u8,
    who: u8,
    name: &str,
    sc: &[&str],
    (at, exp): (i64, i64),
) -> Result<(), StoreError> {
    let new = NewApiKey::new(
        k,
        id_of(id),
        granted(owner(who), scope(sc)),
        ApiKeyName::new(name).unwrap(),
        expiry(at, exp),
    );
    run(s.issue_api_key(new.into_recorded()))
}

fn revoke<S: ApiKeyStore>(s: &S, who: u8, id: u8, at: i64) -> Result<(), StoreError> {
    run(s.revoke_api_key(ApiKeyRevocation::new(owner(who), id_of(id), at).into_recorded()))
}

fn lookup<S: ApiKeyStore>(
    s: &S,
    k: &IssuedApiKey,
    now: i64,
) -> Result<Option<ApiKeyRecord>, Violation> {
    run(s.lookup_api_key(k.hash(), now)).map_err(|_| Violation::StoreFailed)
}

fn list<S: ApiKeyStore>(s: &S, who: u8) -> Result<Vec<ApiKeySummary>, Violation> {
    run(s.list_api_keys(&owner(who))).map_err(|_| Violation::StoreFailed)
}

fn stored(r: Result<(), StoreError>) -> Result<(), Violation> {
    r.map_err(|_| Violation::StoreFailed)
}

const REJECT_REVOKE: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
const REJECT_USE: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::Expired));
const REJECT_DUP: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyRegistered));

/// 逐次の検査。流したケース ID を返す。
fn check_sequential<S: ApiKeyStore + AtRest>(
    make: &dyn Fn() -> S,
) -> Result<Vec<&'static str>, Violation> {
    let kit = Kit::new();
    let mut ran = Vec::new();

    let s = make();
    let (a, b) = (kit.mint(), kit.mint());
    stored(put(&s, &a, 1, 1, "one", &["read"], (0, EXP)))?;
    let r = lookup(&s, &a, EXP - 1)?.ok_or(Violation::RoundtripMismatch)?;
    let same = r.id().as_bytes() == &[1; 16]
        && *r.owner() == owner(1)
        && r.scope().items().iter().map(String::as_str).eq(["read"])
        && r.expires_at_ms() == EXP;
    ensure(same, Violation::RoundtripMismatch)?;
    // 返る行の保存済みのハッシュは、引いた値のものと一致し、別の値のものとは一致しない（7/10）。
    ensure(
        r.matches(a.hash()) && !r.matches(b.hash()),
        Violation::StoredHashMismatch,
    )?;
    ran.push("AUDB-77/roundtrip");

    ensure(lookup(&s, &b, EXP - 1)?.is_none(), Violation::UnknownFound)?;
    ran.push("AUDB-77/unknown");

    // 同じ ID・同じハッシュの再発行は上書きせず、記録も増やさない。
    for (k, id) in [(&a, 1), (&a, 2), (&b, 1)] {
        ensure(
            put(&s, k, id, 1, "other", &["write"], (0, EXP + 5)) == REJECT_DUP,
            Violation::Overwritten,
        )?;
    }
    let r = lookup(&s, &a, EXP - 1)?.ok_or(Violation::Overwritten)?;
    let intact = r.scope().items().iter().map(String::as_str).eq(["read"])
        && r.expires_at_ms() == EXP
        && lookup(&s, &b, EXP - 1)?.is_none();
    ensure(intact, Violation::Overwritten)?;
    ensure(
        s.change_kinds() == [ChangeKind::Issuance],
        Violation::RecordMismatch,
    )?;
    ran.push("AUDB-77/no-overwrite");

    // 期限の境界 3 点（lookup と使用の記録の両方）。
    let id = id_of(1);
    let live_at = |now| -> Result<bool, Violation> {
        let seen = lookup(&s, &a, now)?.is_some();
        let used = run(s.record_api_key_use(&id, now));
        ensure(
            used.is_ok() == seen && (seen || used == REJECT_USE),
            Violation::ExpiredBoundary,
        )?;
        Ok(seen)
    };
    ensure(
        live_at(EXP - 1)? && !live_at(EXP)? && !live_at(EXP + 1)?,
        Violation::ExpiredBoundary,
    )?;
    ran.push("AUDB-77/boundary");

    for exp in PLACEMENTS {
        for (now, valid) in [(exp - 1, true), (exp, false), (exp + 1, false)] {
            let s = make();
            let k = kit.mint();
            stored(put(&s, &k, 1, 1, "t", &["read"], (exp - 1000, exp)))?;
            ensure(
                lookup(&s, &k, now)?.is_some() == valid,
                Violation::ExpiredBoundary,
            )?;
        }
    }
    ran.push("AUDB-77/time-placement");

    // 失効の直後は受理 0 件。失効は単調で、2 回目は拒否され有効に戻らない。
    let s = make();
    let k = kit.mint();
    stored(put(&s, &k, 1, 1, "one", &["read"], (0, EXP)))?;
    stored(revoke(&s, 1, 1, 50))?;
    for _ in 0..ATTEMPTS {
        ensure(
            lookup(&s, &k, EXP - 1)?.is_none(),
            Violation::RevokedAccepted,
        )?;
    }
    ensure(
        run(s.record_api_key_use(&id_of(1), 60)) == REJECT_USE,
        Violation::RevokedAccepted,
    )?;
    ensure(
        revoke(&s, 1, 1, 70) == REJECT_REVOKE,
        Violation::NotMonotonic,
    )?;
    ensure(lookup(&s, &k, EXP - 1)?.is_none(), Violation::NotMonotonic)?;
    ran.push("AUDB-77/revoke-immediate");

    // 他の本人は失効も一覧もできない。未知の ID も同じ拒否。
    let s = make();
    let k = kit.mint();
    stored(put(&s, &k, 1, 1, "one", &["read"], (0, EXP)))?;
    for _ in 0..ATTEMPTS {
        ensure(
            revoke(&s, 2, 1, 50) == REJECT_REVOKE,
            Violation::OtherOwnerRevoked,
        )?;
    }
    ensure(
        lookup(&s, &k, EXP - 1)?.is_some(),
        Violation::OtherOwnerRevoked,
    )?;
    ensure(list(&s, 2)?.is_empty(), Violation::OtherOwnerListed)?;
    ensure(
        revoke(&s, 1, 9, 50) == REJECT_REVOKE,
        Violation::StoreFailed,
    )?;
    ran.push("AUDB-77/other-owner");

    // 一覧は本人の未失効分だけで、欄が合う。
    let s = make();
    let (k1, k2, k3) = (kit.mint(), kit.mint(), kit.mint());
    stored(put(&s, &k1, 1, 1, "one", &["read"], (0, EXP)))?;
    stored(put(&s, &k2, 2, 1, "two", &["read", "write"], (0, EXP + 5)))?;
    stored(put(&s, &k3, 3, 2, "three", &["read"], (0, EXP)))?;
    let l = list(&s, 1)?;
    ensure(
        l.iter().all(|x| x.name().as_str() != "three"),
        Violation::OtherOwnerListed,
    )?;
    ensure(l.len() == 2, Violation::ListMismatch)?;
    let two = l.iter().find(|x| x.name().as_str() == "two");
    let ok = two.is_some_and(|x| {
        x.id().as_bytes() == &[2; 16]
            && x.scope().items().len() == 2
            && x.expires_at_ms() == EXP + 5
            && x.last_used_at_ms().is_none()
    });
    ensure(ok, Violation::ListMismatch)?;
    stored(revoke(&s, 1, 2, 50))?;
    let l = list(&s, 1)?;
    ensure(
        l.len() == 1 && l[0].name().as_str() == "one",
        Violation::ListMismatch,
    )?;
    ran.push("AUDB-77/list");

    // 最後の使用は max で、古い時刻で減らない。引き当てでは変わらない。
    let s = make();
    let k = kit.mint();
    stored(put(&s, &k, 1, 1, "one", &["read"], (0, EXP)))?;
    let last = |s: &S| -> Result<Option<i64>, Violation> {
        Ok(list(s, 1)?.first().and_then(ApiKeySummary::last_used_at_ms))
    };
    stored(run(s.record_api_key_use(&id_of(1), 100)))?;
    stored(run(s.record_api_key_use(&id_of(1), 50)))?;
    ensure(last(&s)? == Some(100), Violation::LastUsedRegressed)?;
    let _ = lookup(&s, &k, 200)?;
    ensure(last(&s)? == Some(100), Violation::ListMismatch)?;
    stored(run(s.record_api_key_use(&id_of(1), 300)))?;
    ensure(last(&s)? == Some(300), Violation::LastUsedRegressed)?;
    ran.push("AUDB-77/last-used");

    // 記録は成功した変更ごとに 1 件。拒否・読み取り・使用の記録は 0 件（HOST-11）。
    let s = make();
    let k = kit.mint();
    stored(put(&s, &k, 1, 1, "one", &["read"], (0, EXP)))?;
    let _ = put(&s, &k, 1, 1, "one", &["read"], (0, EXP));
    let _ = revoke(&s, 2, 1, 50);
    let _ = revoke(&s, 1, 9, 50);
    let _ = lookup(&s, &k, 1)?;
    let _ = run(s.record_api_key_use(&id_of(1), 5));
    ensure(
        s.change_kinds() == [ChangeKind::Issuance],
        Violation::RecordMismatch,
    )?;
    stored(revoke(&s, 1, 1, 60))?;
    ensure(
        s.change_kinds() == [ChangeKind::Issuance, ChangeKind::Revocation],
        Violation::RecordMismatch,
    )?;
    ran.push("AUDB-77/records");

    let s = make();
    let (a, b) = (kit.mint(), kit.mint());
    stored(put(&s, &a, 1, 1, "a", &["read"], (0, EXP)))?;
    stored(put(&s, &b, 2, 1, "b", &["read"], (0, EXP)))?;
    stored(revoke(&s, 1, 1, 50))?;
    let alive = lookup(&s, &b, EXP - 1)?.is_some() && lookup(&s, &a, EXP - 1)?.is_none();
    ensure(alive, Violation::KeysNotIndependent)?;
    ran.push("AUDB-77/keys-independent");

    Ok(ran)
}

/// 同じキーを同時に失効して、成功がちょうど 1 件であること。
fn check_concurrent_revoke<S: ApiKeyStore + AtRest>(
    make: &dyn Fn() -> S,
) -> Result<&'static str, Violation> {
    let kit = Kit::new();
    for _ in 0..ROUNDS {
        let s = make();
        let k = kit.mint();
        stored(put(&s, &k, 1, 1, "one", &["read"], (0, EXP)))?;
        let gate = Barrier::new(CONCURRENT);
        let results = std::thread::scope(|t| {
            let hs: Vec<_> = (0..CONCURRENT)
                .map(|_| {
                    t.spawn(|| {
                        gate.wait();
                        revoke(&s, 1, 1, 50)
                    })
                })
                .collect();
            hs.into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        let wins = results.iter().filter(|r| r.is_ok()).count();
        ensure(wins <= 1, Violation::MultipleWinners)?;
        ensure(wins == 1, Violation::NoWinner)?;
        // AUDB-28・SESS-29: 敗者は全て AlreadyConsumed で拒否される
        ensure(
            results.iter().all(|r| r.is_ok() || *r == REJECT_REVOKE),
            Violation::WrongLoserRejection,
        )?;
        ensure(
            lookup(&s, &k, EXP - 1)?.is_none(),
            Violation::RevokedAccepted,
        )?;
    }
    Ok("AUDB-77/concurrent-revoke")
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    scan::contains(hay, needle)
}

/// 保存の全体のダンプに平文が無いこと（AMTH-17）。`leak_into_name` は呼び出し側が名前の欄へ平文を入れる変異。
fn check_at_rest<S: ApiKeyStore + AtRest>(
    make: &dyn Fn() -> S,
    leak_into_name: bool,
) -> Result<&'static str, Violation> {
    let kit = Kit::new();
    let s = make();
    let mut plains: Vec<SecretString> = Vec::new();
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    for i in 1..=3u8 {
        let mut k = kit.mint();
        let plain = k.take_plaintext().ok_or(Violation::StoreFailed)?;
        s.tap_plaintext(&plain);
        let name = if leak_into_name {
            plain.expose().to_owned()
        } else {
            "ci".to_owned()
        };
        stored(put(&s, &k, i, 1, &name, &["read"], (0, EXP)))?;
        hashes.push(*k.hash().as_bytes());
        plains.push(plain);
    }
    stored(revoke(&s, 1, 1, 50))?;
    stored(run(s.record_api_key_use(&id_of(2), 60)))?;

    let dump = s.dump();
    // 陽性対照: 空の走査・ハッシュを見つけられない走査は合格にしない（AUDB-6）。
    ensure(!dump.is_empty(), Violation::ScanBlind)?;
    ensure(
        hashes
            .iter()
            .all(|h| dump.iter().any(|d| contains(d, h.as_slice()))),
        Violation::ScanBlind,
    )?;
    for p in &plains {
        let needles = scan::needles(p).map_err(|_| Violation::ScanBlind)?;
        let found = scan::scan(scan::Surface::StoreDump, &dump, &needles);
        ensure(found.is_empty(), Violation::PlaintextAtRest)?;
    }
    Ok("AUDB-77/at-rest-scan")
}

/// 全ケースを流す。流した ID の列を返す。
fn run_contract<S: ApiKeyStore + AtRest>(
    make: &dyn Fn() -> S,
) -> Result<Vec<&'static str>, Violation> {
    let mut ran = check_sequential(make)?;
    ran.push(check_at_rest(make, false)?);
    ran.push(check_concurrent_revoke(make)?);
    let mut got = ran.clone();
    let mut want = CASES.to_vec();
    got.sort_unstable();
    want.sort_unstable();
    ensure(got == want, Violation::StoreFailed)?;
    Ok(ran)
}

/// 平文を別の列に持つ変異（`AM-m4`）。`tap_plaintext` で受けた値を生のバイト列でダンプに出す。
struct PlaintextColumn {
    inner: MemoryApiKeyStore,
    form: Form,
    column: Mutex<Vec<SecretString>>,
}

impl PlaintextColumn {
    fn new() -> Self {
        Self::with_form(Form::Raw)
    }
    /// 平文を `form` の形で持つ変異。
    fn with_form(form: Form) -> Self {
        Self {
            inner: MemoryApiKeyStore::new(),
            form,
            column: Mutex::new(Vec::new()),
        }
    }
}

impl AtRest for PlaintextColumn {
    fn dump(&self) -> Vec<Vec<u8>> {
        let mut d = self.inner.dump();
        let c = self.column.lock().unwrap();
        d.extend(c.iter().map(|p| p.expose().as_bytes().to_vec()));
        d
    }
    fn change_kinds(&self) -> Vec<ChangeKind> {
        self.inner.change_kinds()
    }
    fn tap_plaintext(&self, plain: &SecretString) {
        let needles = scan::needles(plain).unwrap();
        let n = needles.iter().find(|n| n.form == self.form).unwrap();
        self.column
            .lock()
            .unwrap()
            .push(SecretString::new(n.text.expose()));
    }
}

macro_rules! delegate_store {
    ($t:ty) => {
        impl ApiKeyStore for $t {
            fn issue_api_key(
                &self,
                new: Recorded<NewApiKey<'_>>,
            ) -> impl Future<Output = Result<(), StoreError>> + Send {
                self.inner.issue_api_key(new)
            }
            fn lookup_api_key(
                &self,
                hash: &super::ApiKeyHash,
                now_ms: i64,
            ) -> impl Future<Output = Result<Option<ApiKeyRecord>, StoreError>> + Send {
                self.inner.lookup_api_key(hash, now_ms)
            }
            fn revoke_api_key(
                &self,
                r: Recorded<ApiKeyRevocation>,
            ) -> impl Future<Output = Result<(), StoreError>> + Send {
                self.inner.revoke_api_key(r)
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
                self.inner.record_api_key_use(id, now_ms)
            }
        }
    };
}

delegate_store!(PlaintextColumn);

/// 何もダンプしない走査（陽性対照の確認用）。
struct BlindWrap {
    inner: MemoryApiKeyStore,
}
impl AtRest for BlindWrap {
    fn dump(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }
    fn change_kinds(&self) -> Vec<ChangeKind> {
        self.inner.change_kinds()
    }
}
delegate_store!(BlindWrap);

#[test]
fn audb77_memory_store_passes_the_contract() {
    let ran = run_contract(&MemoryApiKeyStore::new).unwrap();
    assert_eq!(ran.len(), CASES.len());
}

#[test]
fn amth17_plaintext_at_rest_mutants_are_detected() {
    // 保存先が平文の列を足す変異。
    assert_eq!(
        run_contract(&PlaintextColumn::new).err(),
        Some(Violation::PlaintextAtRest)
    );
    // 7 形のどれで持っても検知する。
    assert_eq!(scan::ALL.len(), 7);
    for form in scan::ALL {
        assert_eq!(
            run_contract(&|| PlaintextColumn::with_form(form)).err(),
            Some(Violation::PlaintextAtRest),
            "{form:?}"
        );
    }
    // 呼び出し側が名前の欄へ平文を入れる変異（型の外の文字列の欄を経由する漏れ）。
    assert_eq!(
        check_at_rest(&MemoryApiKeyStore::new, true).err(),
        Some(Violation::PlaintextAtRest)
    );
    // 何も見えない走査は合格にしない（AUDB-6）。
    let blind = || BlindWrap {
        inner: MemoryApiKeyStore::new(),
    };
    assert_eq!(
        check_at_rest(&blind, false).err(),
        Some(Violation::ScanBlind)
    );
}

/// 変異の件数は減らさない（AUDB-6）。`AM-k1`〜`AM-k3` に当たるものを含む。
const MUTANTS: [(Flaw, Violation); 9] = [
    (Flaw::RevokeIgnored, Violation::RevokedAccepted),
    (Flaw::RevokeAnyOwner, Violation::OtherOwnerRevoked),
    (Flaw::ExpiryInclusive, Violation::ExpiredBoundary),
    (Flaw::OverwritingIssue, Violation::Overwritten),
    (Flaw::ListOtherOwners, Violation::OtherOwnerListed),
    (Flaw::LastUsedRegress, Violation::LastUsedRegressed),
    (Flaw::RecordOnReject, Violation::RecordMismatch),
    (Flaw::LooseLookup, Violation::UnknownFound),
    (Flaw::WrongStoredHash, Violation::StoredHashMismatch),
];

#[test]
fn audb77_contract_mutants_are_detected() {
    assert_eq!(MUTANTS.len(), 9);
    for (flaw, want) in MUTANTS {
        let got = run_contract(&|| MemoryApiKeyStore::with_flaw(flaw)).err();
        assert_eq!(got, Some(want));
    }
}

#[test]
fn audb77_split_revoke_is_found_only_by_the_concurrent_check() {
    let make = || MemoryApiKeyStore::with_flaw(Flaw::SplitRevoke);
    assert!(check_sequential(&make).is_ok());
    assert_eq!(
        check_concurrent_revoke(&make).err(),
        Some(Violation::MultipleWinners)
    );
}
