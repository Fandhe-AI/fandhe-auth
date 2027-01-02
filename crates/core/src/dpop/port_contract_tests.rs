//! DPoP の 4 つの口の契約テスト（TASK-777 5/6。AGCR-19・AGCR-23・AGCR-25・AGCR-26・HOST-23・HOST-25）。
//!
//! 検査関数は実装をジェネリクスかファクトリで受け、合格の試験と変異の試験が同じ関数を使う。違反は種別だけを持つ（SECR-23）。
//! 限界: プロセス内の同時実行だけを見る。2 プロセスでの共有と〔実機〕は含まない。回数（64 並列・100 組）は PoC の値で要件の値ではない。
//! 窓の幅は `test_support` 経由で `limits` に宣言した初期値から取る（AGCR-26）。
//! N4〜N6 は出力の比較による発見的な検査で、鍵の置き場そのものは見ない。
//! 合格は AGCR-56 を満たした証拠でも proof の受理でもない（ACPT-7）。名前・置き場は〔提案〕で人の確認待ち。

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex};

use super::DpopError;
use super::d6_tests::q;
use super::htu::check_htu;
use super::nonce_mac::{NonceMacError, NonceMacPort};
use super::port_fakes::{
    ALL_REPLAY_FAULTS, ConfiguredNonceMac, ConfiguredPublicUrl, MemoryReplayStore, ReplayFault,
    fresh_material,
};
use super::public_url::{PublicUrlError, PublicUrlResolver, RequestPath, TrustedPublicUrl};
use super::replay::{RecordOutcome, ReplayKey, ReplayStore, ReplayStoreError};
use super::test_support::{WF, WP, base, run, signed};
use super::verifier_tests::StubSha;
// 4 つの口のメソッド名が同じなので、ほかの用途の trait は module 経由で名指しする。
use crate::access_claims::{sid, sub};
use crate::low_entropy_hmac;
use fandhe_auth_secret::SecretString;

/// 契約違反の種別。値を運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Violation {
    NotRecordedFirst,
    ReplayAccepted,
    KeysNotIndependent,
    MultipleWinners,
    NoWinner,
    ForgotWithinWindow,
    ResurrectedByClockRewind,
    FailureMasked,
    WrongFailure,
    KeyMismatch,
    InputIgnored,
    MissingAccepted,
    UnresolvableAccepted,
    PathIgnored,
    OtherHostAccepted,
    NotDeterministic,
    Keyless,
    KeyShared,
}

type Verdict = Result<(), Violation>;

const T: i64 = 1_700_000_000_000;
const BASE: &str = "https://example.test";
const THREADS: usize = 64;
const ROUNDS: usize = 100;

fn rkey(i: usize, jti: &str) -> ReplayKey {
    ReplayKey::from_signed(&signed(&base(i).p("jti", &q(jti))), &StubSha)
}

/// `n` 個のスレッドを揃えて同時に `f` を呼ぶ。
fn race<R: Send>(n: usize, f: impl Fn() -> R + Sync) -> Vec<R> {
    let gate = Barrier::new(n);
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..n)
            .map(|_| {
                s.spawn(|| {
                    gate.wait();
                    f()
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().expect("thread")).collect()
    })
}

fn rec<S: ReplayStore>(s: &S, k: &ReplayKey, now: i64) -> Result<bool, Violation> {
    match run(s.record_once(k, now)) {
        Ok(RecordOutcome::Recorded) => Ok(true),
        Ok(RecordOutcome::AlreadyUsed) => Ok(false),
        Err(_) => Err(Violation::WrongFailure),
    }
}

/// R1・R2・R4・R5（AGCR-23・AUDB-71・AGCR-26）。
fn check_replay_sequential<S: ReplayStore>(mk: impl Fn() -> S) -> Verdict {
    let s = mk();
    for i in 0..ROUNDS {
        let k = rkey(i, &format!("id-{i}"));
        if !rec(&s, &k, T)? {
            return Err(Violation::NotRecordedFirst);
        }
        if rec(&s, &k, T)? {
            return Err(Violation::ReplayAccepted);
        }
    }
    let s = mk();
    for k in [rkey(300, "shared"), rkey(301, "shared"), rkey(300, "other")] {
        if !rec(&s, &k, T)? {
            return Err(Violation::KeysNotIndependent);
        }
    }
    let s = mk();
    let k = rkey(400, "w");
    rec(&s, &k, T)?;
    for dt in [1, i64::from(WP + WF) * 1000] {
        if rec(&s, &k, T + dt)? {
            return Err(Violation::ForgotWithinWindow);
        }
    }
    let s = mk();
    let k = rkey(401, "r");
    rec(&s, &k, T)?;
    if rec(&s, &k, T - 1000)? {
        return Err(Violation::ResurrectedByClockRewind);
    }
    Ok(())
}

/// R3: 同じ組を 64 並列で記録して勝者がちょうど 1 件（HOST-25）。
fn check_replay_concurrent<S: ReplayStore>(mk: impl Fn() -> S) -> Verdict {
    let s = mk();
    for set in 0..ROUNDS {
        let k = rkey(500 + set, "race");
        let results = race(THREADS, || rec(&s, &k, T));
        let mut wins = 0;
        for r in results {
            wins += usize::from(r?);
        }
        match wins {
            0 => return Err(Violation::NoWinner),
            1 => {}
            _ => return Err(Violation::MultipleWinners),
        }
    }
    Ok(())
}

/// R6: 注入した失敗は対応する `Err` で返り、`Ok` に倒れない（AUDB-28・AUDB-30）。
fn check_replay_failure<S: ReplayStore>(mk: impl Fn(ReplayFault) -> S) -> Verdict {
    for fault in ALL_REPLAY_FAULTS {
        let s = mk(fault);
        match run(s.record_once(&rkey(600, "f"), T)) {
            Ok(_) => return Err(Violation::FailureMasked),
            Err(ReplayStoreError::Unavailable) if fault == ReplayFault::Unavailable => {}
            Err(ReplayStoreError::Unknown) if fault == ReplayFault::Unknown => {}
            Err(_) => return Err(Violation::WrongFailure),
        }
    }
    Ok(())
}

const NONCE_INPUT: &[u8] = b"contract-input";

fn mac_of<N: NonceMacPort>(n: &N) -> Result<[u8; 32], Violation> {
    run(n.mac_sha256(NONCE_INPUT)).map_err(|_| Violation::WrongFailure)
}

/// N1・N2: 同じ入力には、全インスタンス・並行の呼び出しで同じ MAC が返り（同じ鍵。AGCR-25）、別の入力には別の MAC が返る。
fn check_nonce_present<N: NonceMacPort>(mk: impl Fn() -> N) -> Verdict {
    let (a, b) = (mk(), mk());
    let reference = mac_of(&a)?;
    if mac_of(&b)? != reference {
        return Err(Violation::KeyMismatch);
    }
    let other = run(a.mac_sha256(b"contract-input-2")).map_err(|_| Violation::WrongFailure)?;
    if other == reference {
        return Err(Violation::InputIgnored);
    }
    let same = race(THREADS, || (0..ROUNDS).all(|_| mac_of(&a) == Ok(reference)));
    if same.iter().all(|ok| *ok) {
        Ok(())
    } else {
        Err(Violation::KeyMismatch)
    }
}

/// N3: 欠け・使えないは対応する `Err` で、仮の鍵の `Ok` にしない（HOST-23）。
fn check_nonce_failures<M: NonceMacPort, U: NonceMacPort>(missing: &M, unavailable: &U) -> Verdict {
    match run(missing.mac_sha256(NONCE_INPUT)) {
        Err(NonceMacError::Missing) => {}
        Ok(_) => return Err(Violation::MissingAccepted),
        Err(NonceMacError::Unavailable) => return Err(Violation::WrongFailure),
    }
    match run(unavailable.mac_sha256(NONCE_INPUT)) {
        Err(NonceMacError::Unavailable) => Ok(()),
        Ok(_) => Err(Violation::MissingAccepted),
        Err(NonceMacError::Missing) => Err(Violation::WrongFailure),
    }
}

/// N4: 鍵なしの SHA-256 と、空の鍵の HMAC の値を返さない（SECR-9・HOST-23）。
/// HMAC は 64 バイトまでの鍵を 0 で埋めるので、全て 0 の鍵も空の鍵と同じ値になる。
fn check_nonce_keyed<N: NonceMacPort>(n: &N) -> Verdict {
    let value = mac_of(n)?;
    let plain = ring::digest::digest(&ring::digest::SHA256, NONCE_INPUT);
    let empty = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &[]);
    let empty = ring::hmac::sign(&empty, NONCE_INPUT);
    if value.as_slice() == plain.as_ref() || value.as_slice() == empty.as_ref() {
        return Err(Violation::Keyless);
    }
    Ok(())
}

/// N5: 同じ入力に、ほかの用途の口と同じ MAC を返さない（鍵を兼ねていない。AGCR-25・AVLB-28）。
/// `sub` と `sid` が同じ鍵であることは違反にしない（task-509 の記録の仮の読み）。
fn check_nonce_key_is_separate<N: NonceMacPort>(
    nonce: &N,
    sub: &dyn sub::SubMacPort,
    sid: &dyn sid::SidMacPort,
    low: &dyn low_entropy_hmac::LowEntropyMacPort,
) -> Verdict {
    let value = mac_of(nonce)?;
    let others = [
        sub.mac_sha256(NONCE_INPUT)
            .map_err(|_| Violation::WrongFailure)?,
        sid.mac_sha256(NONCE_INPUT)
            .map_err(|_| Violation::WrongFailure)?,
        low.mac_sha256(&[NONCE_INPUT])
            .map_err(|_| Violation::WrongFailure)?,
    ];
    if others.contains(&value) {
        return Err(Violation::KeyShared);
    }
    Ok(())
}

/// N6: 別の鍵の口は、同じ入力に別の MAC を返す（鍵を読まない実装・固定の鍵・鍵なしのハッシュの別の形を見つける。HOST-23）。
fn check_nonce_uses_its_key<N: NonceMacPort>(a: &N, b: &N) -> Verdict {
    if mac_of(a)? == mac_of(b)? {
        return Err(Violation::Keyless);
    }
    Ok(())
}

// ほかの用途の口の代役。試験用の材料で計算する同じ入れ物を使う。

impl sub::SubMacPort for ConfiguredNonceMac {
    fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], sub::SubMacPortFailed> {
        run(NonceMacPort::mac_sha256(self, input)).map_err(|_| sub::SubMacPortFailed)
    }
}

impl sid::SidMacPort for ConfiguredNonceMac {
    fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], sid::SidMacPortFailed> {
        run(NonceMacPort::mac_sha256(self, input)).map_err(|_| sid::SidMacPortFailed)
    }
}

impl low_entropy_hmac::LowEntropyMacPort for ConfiguredNonceMac {
    fn mac_sha256(
        &self,
        parts: &[&[u8]],
    ) -> Result<[u8; 32], low_entropy_hmac::LowEntropyMacPortFailed> {
        self.mac_parts(parts)
            .map_err(|_| low_entropy_hmac::LowEntropyMacPortFailed)
    }
}

fn path(p: &str) -> RequestPath {
    RequestPath::new(p).expect("path")
}

fn proof_htu(i: usize, htu: &str) -> super::signature::SignedProof {
    signed(&base(i).p("htu", &q(htu)))
}

/// U1〜U3: 既知の path は `BASE + path` に解決し、未知の path は `Unresolvable`（AGCR-19）。
/// `known` は `/t`・`/u` を持つ構成。
fn check_resolver<P: PublicUrlResolver>(r: &P) -> Verdict {
    for p in ["/t", "/u"] {
        let url = r.resolve(&path(p)).map_err(|_| Violation::WrongFailure)?;
        if check_htu(&proof_htu(700, &format!("{BASE}{p}")), url.as_str()).is_err() {
            return Err(Violation::PathIgnored);
        }
        if check_htu(
            &proof_htu(701, &format!("https://other.test{p}")),
            url.as_str(),
        ) != Err(DpopError::Htu)
        {
            return Err(Violation::OtherHostAccepted);
        }
    }
    match r.resolve(&path("/zz")) {
        Err(PublicUrlError::Unresolvable) => {}
        Ok(_) => return Err(Violation::UnresolvableAccepted),
        Err(PublicUrlError::Invalid) => return Err(Violation::WrongFailure),
    }
    let proof = proof_htu(702, &format!("{BASE}/t"));
    let same = race(THREADS, || {
        (0..ROUNDS).all(|_| {
            r.resolve(&path("/t"))
                .is_ok_and(|u| check_htu(&proof, u.as_str()).is_ok())
        })
    });
    if same.iter().all(|ok| *ok) {
        Ok(())
    } else {
        Err(Violation::NotDeterministic)
    }
}

/// U4: 不正な構成は `Invalid`。
fn check_resolver_invalid<P: PublicUrlResolver>(r: &P) -> Verdict {
    match r.resolve(&path("/t")) {
        Err(PublicUrlError::Invalid) => Ok(()),
        _ => Err(Violation::WrongFailure),
    }
}

fn known() -> ConfiguredPublicUrl {
    ConfiguredPublicUrl::new(BASE, &["/t", "/u"])
}

// ---- 合格 ----

#[test]
fn host_25_replay_store_passes_contract() {
    assert_eq!(check_replay_sequential(MemoryReplayStore::new), Ok(()));
    assert_eq!(check_replay_concurrent(MemoryReplayStore::new), Ok(()));
    assert_eq!(check_replay_failure(MemoryReplayStore::failing), Ok(()));
}

#[test]
fn agcr_23_failure_does_not_consume_the_pair() {
    for fault in ALL_REPLAY_FAULTS {
        let failing = MemoryReplayStore::failing(fault);
        let k = rkey(610, "c");
        assert!(run(failing.record_once(&k, T)).is_err());
        assert_eq!(failing.recorded_len(), 0);
        // 同じインスタンスで失敗を外すと、組が未消費のまま記録できる。
        failing.clear_fault();
        assert_eq!(rec(&failing, &k, T), Ok(true));
    }
}

#[test]
fn agcr_25_nonce_mac_port_passes_contract() {
    assert_eq!(
        {
            let material = fresh_material();
            check_nonce_present(move || ConfiguredNonceMac::present(material.clone()))
        },
        Ok(())
    );
    assert_eq!(
        check_nonce_failures(
            &ConfiguredNonceMac::missing(),
            &ConfiguredNonceMac::unavailable()
        ),
        Ok(())
    );
    assert_eq!(
        check_nonce_keyed(&ConfiguredNonceMac::present(fresh_material())),
        Ok(())
    );
    assert_eq!(
        check_nonce_uses_its_key(
            &ConfiguredNonceMac::present(fresh_material()),
            &ConfiguredNonceMac::present(fresh_material())
        ),
        Ok(())
    );
    // 空の材料は空の鍵の MAC にならず、欠けとして返る。
    assert_eq!(
        check_nonce_failures(
            &ConfiguredNonceMac::present(SecretString::new(String::new())),
            &ConfiguredNonceMac::unavailable()
        ),
        Ok(())
    );
}

#[test]
fn avlb_28_nonce_key_is_separate_from_other_uses() {
    let mk = || ConfiguredNonceMac::present(fresh_material());
    let nonce = mk();
    assert_eq!(
        check_nonce_key_is_separate(&nonce, &mk(), &mk(), &mk()),
        Ok(())
    );
    // `sub` と `sid` が同じ鍵でも、nonce の鍵と別なら合格する。
    let derive = mk();
    assert_eq!(
        check_nonce_key_is_separate(&nonce, &derive, &derive, &mk()),
        Ok(())
    );
}

#[test]
fn agcr_19_public_url_resolver_passes_contract() {
    assert_eq!(check_resolver(&known()), Ok(()));
    assert_eq!(
        check_resolver_invalid(&ConfiguredPublicUrl::new("not a url", &["/t"])),
        Ok(())
    );
}

// ---- 変異（同じ検査関数が違反を返す） ----

struct MutStore {
    kind: Mut,
    seen: Mutex<HashMap<[u8; 32], i64>>,
    gate: Barrier,
    calls: AtomicUsize,
}

#[derive(Clone, Copy)]
enum Mut {
    AlwaysRecorded,
    JtiOnly,
    ThumbOnly,
    ReadThenWrite,
    ShortRetention,
    ForgetOnRewind,
    IgnoreFault,
}

impl MutStore {
    fn new(kind: Mut) -> Self {
        Self {
            kind,
            seen: Mutex::new(HashMap::new()),
            gate: Barrier::new(THREADS),
            calls: AtomicUsize::new(0),
        }
    }
}

impl ReplayStore for MutStore {
    async fn record_once(
        &self,
        key: &ReplayKey,
        now_ms: i64,
    ) -> Result<RecordOutcome, ReplayStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let id = match self.kind {
            Mut::JtiOnly => *key.jti_sha256(),
            Mut::ThumbOnly => *key.thumbprint_bytes(),
            _ => {
                let mut id = *key.jti_sha256();
                for (a, b) in id.iter_mut().zip(key.thumbprint_bytes()) {
                    *a ^= b.rotate_left(3);
                }
                id
            }
        };
        if matches!(self.kind, Mut::AlwaysRecorded) {
            return Ok(RecordOutcome::Recorded);
        }
        if matches!(self.kind, Mut::ReadThenWrite) {
            let present = self.seen.lock().unwrap().contains_key(&id);
            self.gate.wait();
            return Ok(if present {
                RecordOutcome::AlreadyUsed
            } else {
                self.seen.lock().unwrap().insert(id, now_ms);
                RecordOutcome::Recorded
            });
        }
        let mut seen = self.seen.lock().unwrap();
        let forget = seen.get(&id).is_some_and(|t| match self.kind {
            Mut::ShortRetention => now_ms - t > 30_000,
            Mut::ForgetOnRewind => now_ms < *t,
            _ => false,
        });
        if seen.contains_key(&id) && !forget {
            return Ok(RecordOutcome::AlreadyUsed);
        }
        seen.insert(id, now_ms);
        Ok(RecordOutcome::Recorded)
    }
}

#[test]
fn host_25_mutants_of_replay_store_are_detected() {
    let seq = |kind| check_replay_sequential(move || MutStore::new(kind));
    assert_eq!(seq(Mut::AlwaysRecorded), Err(Violation::ReplayAccepted));
    assert_eq!(seq(Mut::JtiOnly), Err(Violation::KeysNotIndependent));
    assert_eq!(seq(Mut::ThumbOnly), Err(Violation::KeysNotIndependent));
    assert_eq!(seq(Mut::ShortRetention), Err(Violation::ForgotWithinWindow));
    assert_eq!(
        seq(Mut::ForgetOnRewind),
        Err(Violation::ResurrectedByClockRewind)
    );
    assert_eq!(
        check_replay_concurrent(|| MutStore::new(Mut::ReadThenWrite)),
        Err(Violation::MultipleWinners)
    );
    assert_eq!(
        check_replay_failure(|_| MutStore::new(Mut::IgnoreFault)),
        Err(Violation::FailureMasked)
    );
    // 正しい実装は同じ関数を通る（陽性対照）。
    assert_eq!(seq(Mut::IgnoreFault), Ok(()));
}

struct MutMac {
    per_instance: Option<SecretString>,
    placeholder_on_missing: bool,
}

impl NonceMacPort for MutMac {
    async fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], NonceMacError> {
        let material = match &self.per_instance {
            Some(m) => m.clone(),
            None if self.placeholder_on_missing => fresh_material(),
            None => return Err(NonceMacError::Missing),
        };
        ConfiguredNonceMac::present(material)
            .mac_sha256(input)
            .await
    }
}

/// 入力を読まず、常に同じ値を返す口。
struct ConstantMac;

impl NonceMacPort for ConstantMac {
    async fn mac_sha256(&self, _: &[u8]) -> Result<[u8; 32], NonceMacError> {
        Ok([0; 32])
    }
}

#[test]
fn agcr_25_mutants_of_nonce_mac_port_are_detected() {
    assert_eq!(
        check_nonce_present(|| ConstantMac),
        Err(Violation::InputIgnored)
    );
    let per_instance = || MutMac {
        per_instance: Some(fresh_material()),
        placeholder_on_missing: false,
    };
    assert_eq!(
        check_nonce_present(per_instance),
        Err(Violation::KeyMismatch)
    );
    let placeholder = MutMac {
        per_instance: None,
        placeholder_on_missing: true,
    };
    assert_eq!(
        check_nonce_failures(&placeholder, &placeholder),
        Err(Violation::MissingAccepted)
    );
    // 欠けと使えないを取り違える実装は検出される。
    assert_eq!(
        check_nonce_failures(
            &ConfiguredNonceMac::unavailable(),
            &ConfiguredNonceMac::missing()
        ),
        Err(Violation::WrongFailure)
    );
}

/// 構成の鍵を使わない口（鍵なしのハッシュ・空の鍵・0 で埋めた鍵・固定の鍵）。
/// 固定の鍵の材料は実行時に生成して保持し、直書きしない（SECR-23）。
#[derive(Clone, Copy)]
enum UnkeyedMac<'a> {
    PlainSha256,
    EmptyKey,
    ZeroKey,
    FixedKey(&'a ConfiguredNonceMac),
}

impl NonceMacPort for UnkeyedMac<'_> {
    async fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], NonceMacError> {
        let hmac = |key: &[u8]| {
            let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
            ring::hmac::sign(&key, input).as_ref().try_into()
        };
        match self {
            Self::PlainSha256 => ring::digest::digest(&ring::digest::SHA256, input)
                .as_ref()
                .try_into(),
            Self::EmptyKey => hmac(&[]),
            Self::ZeroKey => hmac(&<[u8; ring::digest::SHA256_OUTPUT_LEN]>::default()),
            Self::FixedKey(retained) => return retained.mac_sha256(input).await,
        }
        .map_err(|_| NonceMacError::Unavailable)
    }
}

#[test]
fn secr_9_unkeyed_nonce_mac_is_detected() {
    for kind in [
        UnkeyedMac::PlainSha256,
        UnkeyedMac::EmptyKey,
        UnkeyedMac::ZeroKey,
    ] {
        // 同じ鍵・入力の検査は通り、N4 だけが見つける。
        assert_eq!(check_nonce_present(move || kind), Ok(()));
        assert_eq!(check_nonce_keyed(&kind), Err(Violation::Keyless));
    }
    // 空の鍵で `Ok` を返すと、鍵が無い状態の検査も通らない。
    assert_eq!(
        check_nonce_failures(&UnkeyedMac::EmptyKey, &ConfiguredNonceMac::unavailable()),
        Err(Violation::MissingAccepted)
    );
    // 固定の鍵は N4 を通り、N6 だけが見つける。
    let retained = ConfiguredNonceMac::present(fresh_material());
    let fixed = UnkeyedMac::FixedKey(&retained);
    assert_eq!(check_nonce_keyed(&fixed), Ok(()));
    assert_eq!(
        check_nonce_uses_its_key(&fixed, &fixed),
        Err(Violation::Keyless)
    );
}

#[test]
fn avlb_28_shared_nonce_key_is_detected() {
    let material = fresh_material();
    let shared = || ConfiguredNonceMac::present(material.clone());
    let own = || ConfiguredNonceMac::present(fresh_material());
    let nonce = shared();
    for (sub, sid, low) in [
        (shared(), own(), own()),
        (own(), shared(), own()),
        (own(), own(), shared()),
    ] {
        assert_eq!(
            check_nonce_key_is_separate(&nonce, &sub, &sid, &low),
            Err(Violation::KeyShared)
        );
    }
}

struct MutUrl {
    ignore_path: bool,
    default_for_unknown: bool,
}

impl PublicUrlResolver for MutUrl {
    fn resolve(&self, p: &RequestPath) -> Result<TrustedPublicUrl, PublicUrlError> {
        let known = HashSet::from(["/t", "/u"]).contains(p.as_str());
        let target = if self.ignore_path || (!known && self.default_for_unknown) {
            "/t"
        } else {
            p.as_str()
        };
        if !known && !self.default_for_unknown {
            return Err(PublicUrlError::Unresolvable);
        }
        TrustedPublicUrl::new(&format!("{BASE}{target}"))
    }
}

#[test]
fn agcr_19_mutants_of_resolver_are_detected() {
    let ignore = MutUrl {
        ignore_path: true,
        default_for_unknown: false,
    };
    assert_eq!(check_resolver(&ignore), Err(Violation::PathIgnored));
    let default = MutUrl {
        ignore_path: false,
        default_for_unknown: true,
    };
    assert_eq!(
        check_resolver(&default),
        Err(Violation::UnresolvableAccepted)
    );
    assert_eq!(
        check_resolver(&MutUrl {
            ignore_path: false,
            default_for_unknown: false
        }),
        Ok(())
    );
}

#[test]
fn agcr_27_violation_debug_is_the_kind_only() {
    assert_eq!(format!("{:?}", Violation::KeyMismatch), "KeyMismatch");
    for d in [
        format!("{:?}", MemoryReplayStore::new()),
        format!("{:?}", ConfiguredNonceMac::present(fresh_material())),
        format!("{:?}", known()),
    ] {
        assert!(d.ends_with("(..)"), "{d}");
    }
}
