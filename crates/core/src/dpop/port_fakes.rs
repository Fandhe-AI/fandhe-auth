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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fandhe_auth_secret::SecretString;

use super::nonce_key::{NonceKey, NonceKeyError, NonceKeyProvider};
use super::public_url::{PublicUrlError, PublicUrlResolver, RequestPath, TrustedPublicUrl};
use super::replay::{RecordOutcome, ReplayKey, ReplayStore, ReplayStoreError};

/// 呼び出し回数の handle。
pub(super) type Calls = Arc<AtomicUsize>;

pub(super) fn calls(c: &Calls) -> usize {
    c.load(Ordering::SeqCst)
}

type Pair = ([u8; 32], [u8; 32]);

/// `ReplayStore` に注入する失敗。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReplayFault {
    Unavailable,
    Unknown,
}

pub(super) const ALL_REPLAY_FAULTS: [ReplayFault; 2] =
    [ReplayFault::Unavailable, ReplayFault::Unknown];

/// メモリの `ReplayStore`。1 回の lock の中で「無ければ入れる」を行い（AGCR-23・AUDB-2）、保持は無期限。
pub(super) struct MemoryReplayStore {
    fault: Option<ReplayFault>,
    seen: Mutex<HashMap<Pair, i64>>,
    calls: Calls,
}

impl MemoryReplayStore {
    pub(super) fn new() -> Self {
        Self {
            fault: None,
            seen: Mutex::new(HashMap::new()),
            calls: Calls::default(),
        }
    }

    /// 常に `Err` を返し、何も記録しない。
    pub(super) fn failing(fault: ReplayFault) -> Self {
        Self {
            fault: Some(fault),
            ..Self::new()
        }
    }

    pub(super) fn calls(&self) -> Calls {
        self.calls.clone()
    }

    /// 記録の件数だけを返す（値は返さない）。
    pub(super) fn recorded_len(&self) -> usize {
        self.seen.lock().map_or(usize::MAX, |g| g.len())
    }
}

impl ReplayStore for MemoryReplayStore {
    async fn record_once(
        &self,
        key: &ReplayKey,
        now_ms: i64,
    ) -> Result<RecordOutcome, ReplayStoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.fault {
            Some(ReplayFault::Unavailable) => return Err(ReplayStoreError::Unavailable),
            Some(ReplayFault::Unknown) => return Err(ReplayStoreError::Unknown),
            None => {}
        }
        // 毒は成功に倒さず、成否不明の失敗にする（AUDB-28）。
        let mut seen = self.seen.lock().map_err(|_| ReplayStoreError::Unknown)?;
        let k = (*key.thumbprint_bytes(), *key.jti_sha256());
        if let Entry::Vacant(e) = seen.entry(k) {
            e.insert(now_ms);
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

enum KeyMode {
    Present(String),
    Missing,
    Unavailable,
}

/// 構成から鍵を返す `NonceKeyProvider`。同じ材料で作った複数のインスタンスは同じ鍵を返す（AGCR-25）。
pub(super) struct ConfiguredNonceKey {
    mode: KeyMode,
    calls: Calls,
}

impl ConfiguredNonceKey {
    /// 材料は試験用の固定の短い値にする。空は `Missing` に倒れる。
    pub(super) fn present(material: &str) -> Self {
        Self::with(KeyMode::Present(material.to_string()))
    }

    pub(super) fn missing() -> Self {
        Self::with(KeyMode::Missing)
    }

    pub(super) fn unavailable() -> Self {
        Self::with(KeyMode::Unavailable)
    }

    fn with(mode: KeyMode) -> Self {
        Self {
            mode,
            calls: Calls::default(),
        }
    }

    pub(super) fn calls(&self) -> Calls {
        self.calls.clone()
    }
}

impl NonceKeyProvider for ConfiguredNonceKey {
    async fn current_key(&self) -> Result<NonceKey, NonceKeyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match &self.mode {
            KeyMode::Present(m) => {
                NonceKey::new(SecretString::new(m.clone())).ok_or(NonceKeyError::Missing)
            }
            KeyMode::Missing => Err(NonceKeyError::Missing),
            KeyMode::Unavailable => Err(NonceKeyError::Unavailable),
        }
    }
}

impl fmt::Debug for ConfiguredNonceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConfiguredNonceKey(..)")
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
