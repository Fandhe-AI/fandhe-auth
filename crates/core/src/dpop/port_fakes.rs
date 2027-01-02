//! DPoP の 4 つの口の代替アダプター（TASK-777 5/6。AGCR-56・HOST-21・HOST-23・HOST-25・LIB-7）。
//!
//! 試験ビルドだけの module で、公開 API にも feature にも出さない（DPOL-28）。名前・置き場は〔提案〕で人の確認待ち（ACPT-7）。
//! 〔モック〕の合格を確定に数えず、AGCR-56 を満たした証拠とも読まない。契約テストと変異は `port_contract_tests` が持つ。
//! `Clock` は既存の `crate::ports::fixed::FixedClock` を使う（HOST-1・HOST-25 の契約テストは `ports/contract_tests.rs`）。
//! `Clock` に失敗の種別は無く（P1）、失敗の注入は作らない。`Default` を持たず、`Mutex` の毒は `Ok` に倒さない。
//! 呼び出し回数は `Arc` の handle で外から読める（`DpopPorts` が口を所有するため）。値は返さない。

use core::fmt;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fandhe_auth_secret::SecretString;

use super::nonce_mac::{NonceMacError, NonceMacPort};
use super::public_url::{PublicUrlError, PublicUrlResolver, RequestPath, TrustedPublicUrl};
use super::replay::{RecordOutcome, ReplayKey, ReplayStore, ReplayStoreError};

/// 呼び出し回数の handle。
pub(super) type Calls = Arc<AtomicUsize>;

pub(super) fn calls(c: &Calls) -> usize {
    c.load(Ordering::SeqCst)
}

type Pair = ([u8; 32], [u8; 32]);

/// 試験用の鍵材料を実行時に作る（SECR-23: 固定の値をコミットしない）。暗号用の乱数ではなく、試験の入れ物の中身だけに使う。
///
/// 十分性の根拠: 値は代替アダプターの内部に閉じ、試験の HMAC の鍵にだけ使う。本番の鍵には使わない（DPOL-4・DPOL-47）。
/// 試験で要るのは「実行ごと・インスタンスごとに異なり、固定の値がコミットされない」ことだけで、予測困難性は要らない。
/// 生成経路はこの関数 1 つだけで、ほかの試験も `fresh_material()` を呼ぶ。
pub(super) fn fresh_material() -> SecretString {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let state = std::collections::hash_map::RandomState::new();
    let mut out = String::new();
    for _ in 0..4 {
        let mut h = state.build_hasher();
        h.write_usize(SEQ.fetch_add(1, Ordering::SeqCst));
        out.push_str(&format!("{:016x}", h.finish()));
    }
    SecretString::new(out)
}

/// `ReplayStore` に注入する失敗。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReplayFault {
    Unavailable,
    Unknown,
}

pub(super) const ALL_REPLAY_FAULTS: [ReplayFault; 2] =
    [ReplayFault::Unavailable, ReplayFault::Unknown];

/// メモリの `ReplayStore`。1 回の lock の中で「無ければ入れる」を行い（AGCR-23・AUDB-2）、保持は既定で無期限。
pub(super) struct MemoryReplayStore {
    retention_ms: Option<u64>,
    fault: Mutex<Option<ReplayFault>>,
    seen: Mutex<HashMap<Pair, i64>>,
    calls: Calls,
    recorded: Calls,
}

impl MemoryReplayStore {
    pub(super) fn new() -> Self {
        Self {
            retention_ms: None,
            fault: Mutex::new(None),
            seen: Mutex::new(HashMap::new()),
            calls: Calls::default(),
            recorded: Calls::default(),
        }
    }

    /// 記録の時刻から `ms` を厳密に超えた記録を無いものとして扱う（保持。AUDB-71 の掃除の代わり）。
    pub(super) fn with_retention_ms(ms: u64) -> Self {
        Self {
            retention_ms: Some(ms),
            ..Self::new()
        }
    }

    /// 常に `Err` を返し、何も記録しない。
    pub(super) fn failing(fault: ReplayFault) -> Self {
        let s = Self::new();
        s.set_fault(Some(fault));
        s
    }

    /// 注入した失敗を外す（同じインスタンスで未消費を確かめるため）。
    pub(super) fn clear_fault(&self) {
        self.set_fault(None);
    }

    fn set_fault(&self, f: Option<ReplayFault>) {
        // Mutex の poison は黙って無視せず、試験を失敗させる。
        *self.fault.lock().expect("fault lock poisoned") = f;
    }

    /// 記録した件数の handle（口を `DpopPorts` に渡した後も読める。値は返さない）。
    pub(super) fn recorded(&self) -> Calls {
        self.recorded.clone()
    }

    pub(super) fn calls(&self) -> Calls {
        self.calls.clone()
    }

    /// 記録の件数だけを返す（値は返さない）。
    pub(super) fn recorded_len(&self) -> usize {
        self.seen.lock().expect("seen lock poisoned").len()
    }
}

impl ReplayStore for MemoryReplayStore {
    async fn record_once(
        &self,
        key: &ReplayKey,
        now_ms: i64,
    ) -> Result<RecordOutcome, ReplayStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        // 毒は成功に倒さず、成否不明の失敗にする（AUDB-28）。
        let fault = *self.fault.lock().map_err(|_| ReplayStoreError::Unknown)?;
        match fault {
            Some(ReplayFault::Unavailable) => return Err(ReplayStoreError::Unavailable),
            Some(ReplayFault::Unknown) => return Err(ReplayStoreError::Unknown),
            None => {}
        }
        // 毒は成功に倒さず、成否不明の失敗にする（AUDB-28）。
        let mut seen = self.seen.lock().map_err(|_| ReplayStoreError::Unknown)?;
        let k = (*key.thumbprint_bytes(), *key.jti_sha256());
        if let (Some(ret), Some(at)) = (self.retention_ms, seen.get(&k).copied()) {
            // 保持を厳密に超えたときだけ忘れる。時刻が戻っても忘れない。
            if i128::from(now_ms) - i128::from(at) > i128::from(ret) {
                seen.remove(&k);
            }
        }
        if let Entry::Vacant(e) = seen.entry(k) {
            e.insert(now_ms);
            self.recorded.fetch_add(1, Ordering::SeqCst);
            Ok(RecordOutcome::Recorded)
        } else {
            Ok(RecordOutcome::AlreadyUsed)
        }
    }
}

impl fmt::Debug for MemoryReplayStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemoryReplayStore(..)")
    }
}

enum MacMode {
    Present(SecretString),
    Missing,
    Unavailable,
}

/// 構成の鍵で計算する `NonceMacPort`。同じ材料で作った複数のインスタンスは同じ MAC を返す（AGCR-25）。
pub(super) struct ConfiguredNonceMac {
    mode: MacMode,
    calls: Calls,
}

impl ConfiguredNonceMac {
    /// 材料は `SecretString` で受ける（SECR-30）。空は `Missing` に倒れる。
    pub(super) fn present(material: SecretString) -> Self {
        Self::with(MacMode::Present(material))
    }

    pub(super) fn missing() -> Self {
        Self::with(MacMode::Missing)
    }

    pub(super) fn unavailable() -> Self {
        Self::with(MacMode::Unavailable)
    }

    fn with(mode: MacMode) -> Self {
        Self {
            mode,
            calls: Calls::default(),
        }
    }

    pub(super) fn calls(&self) -> Calls {
        self.calls.clone()
    }

    /// 部品を連結せず、HMAC の逐次の更新で順に与える（SECR-15・SECR-30）。
    pub(super) fn mac_parts(&self, parts: &[&[u8]]) -> Result<[u8; 32], NonceMacError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match &self.mode {
            MacMode::Present(m) if !m.expose().is_empty() => {
                let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, m.expose().as_bytes());
                let mut ctx = ring::hmac::Context::with_key(&key);
                for part in parts {
                    ctx.update(part);
                }
                ctx.sign()
                    .as_ref()
                    .try_into()
                    .map_err(|_| NonceMacError::Unavailable)
            }
            MacMode::Present(_) | MacMode::Missing => Err(NonceMacError::Missing),
            MacMode::Unavailable => Err(NonceMacError::Unavailable),
        }
    }
}

impl NonceMacPort for ConfiguredNonceMac {
    async fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], NonceMacError> {
        self.mac_parts(&[input])
    }
}

impl fmt::Debug for ConfiguredNonceMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConfiguredNonceMac(..)")
    }
}

/// 構成の `base` だけから URL を作る `PublicUrlResolver`。入力は `RequestPath` だけ（CSRF-40・CSRF-48 は移管済みで、実行は組込み先）。
/// 未知の path は `Unresolvable`。既定の URL に落とさず、外向きの通信をしない。
pub(super) struct ConfiguredPublicUrl {
    base: String,
    known_paths: Vec<String>,
}

impl ConfiguredPublicUrl {
    pub(super) fn new(base: &str, known_paths: &[&str]) -> Self {
        Self {
            base: base.to_string(),
            known_paths: known_paths.iter().map(|p| (*p).to_string()).collect(),
        }
    }
}

impl PublicUrlResolver for ConfiguredPublicUrl {
    fn resolve(&self, path: &RequestPath) -> Result<TrustedPublicUrl, PublicUrlError> {
        if !self.known_paths.iter().any(|p| p == path.as_str()) {
            return Err(PublicUrlError::Unresolvable);
        }
        TrustedPublicUrl::new(&format!("{}{}", self.base, path.as_str()))
    }
}

impl fmt::Debug for ConfiguredPublicUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConfiguredPublicUrl(..)")
    }
}

/// 複数のインスタンスが 1 つの記録を共有する形の handle（AGCR-23）。`MemoryReplayStore` へ転送するだけ。
#[derive(Clone)]
pub(super) struct SharedReplayStore(Arc<MemoryReplayStore>);

impl SharedReplayStore {
    pub(super) fn new(inner: MemoryReplayStore) -> Self {
        Self(Arc::new(inner))
    }
}

impl ReplayStore for SharedReplayStore {
    async fn record_once(
        &self,
        key: &ReplayKey,
        now_ms: i64,
    ) -> Result<RecordOutcome, ReplayStoreError> {
        self.0.record_once(key, now_ms).await
    }
}

impl fmt::Debug for SharedReplayStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedReplayStore(..)")
    }
}
