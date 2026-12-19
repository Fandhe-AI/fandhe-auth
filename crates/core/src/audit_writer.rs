//! 監査の書き手と種類の列挙（TASK-477 2/8。AAUD-1・AAUD-5・AUDB-50・HOST-10・HOST-13）。
//!
//! 書き手は契約の `AuditStore::append_audit_entry` だけを 1 回呼ぶ。種類は列挙からしか作れない。
//! この型を置いても AAUD-1〜AAUD-3・AAUD-5・AAUD-9・HOST-11 を満たしたことにはならない（ACPT-7・CG-2）。
//! 状態を変える操作と同じ原子的な単位で書く経路（HOST-11・AAUD-9）は未決で、どの種類をこの経路で書くかも人が決める。
//! 名前・置き場・公開範囲・仮称コードはすべて仮称で人の確認待ち。種類の一覧は `docs/records/task-477-audit-kinds.md`。
//! 登録・ログイン系の `AuditEvent` の作り方は子 module `login`（3/8）、トークン・セッション失効は `token`（4/8）に置く。
//! 失敗の監査を業務の後に書く書き手は子 module `failed_attempt`（TASK-601 2/4。AUDB-26）に置く。
//! 本人 ID を持てない事象（区分 B）の作り方と欠けの検査は子 module `principal_absent`（5/8。AAUD-3）に置く。
//! 本人への通知の配送失敗の記録の作り方は子 module `notice_delivery`（TASK-491 2/6。AAUD-40）に置く。
//! 再招待の発行の記録（確認の 3 項目つき）の作り方は子 module `reinvite`（TASK-456 3/8。AAUD-19）に置く。
//! 利用者 100 人の操作の再現は試験専用の子 module `replay`（6/8）に置く。
//! 件数の比較と表に無い種類の検査は試験専用の子 module `tally`（7/8）に置く。
//! 自社 RP 用の sector と sector に属さないクライアントでの確かめは試験専用の子 module `sector_kinds`（TASK-478 3/4。AAUD-4）に置く。

mod failed_attempt;
mod login;
mod notice_delivery;
mod principal_absent;
mod reinvite;
#[cfg(test)]
mod replay;
#[cfg(test)]
mod sector_kinds;
#[cfg(test)]
mod tally;
mod token;

use std::fmt;
use std::future::Future;

use crate::db_contract::{
    AuditActor, AuditDetail, AuditIssuance, AuditKind, AuditSource, AuditStore, AuditTarget,
    NewAuditEntry, StoreError,
};

const fn code(c: &'static str) -> AuditKind {
    match AuditKind::new(c) {
        Some(k) => k,
        None => panic!("invalid audit kind code"),
    }
}

/// 監査の種類（TASK-477 の 7 種類・TASK-601 の失敗 3 種・TASK-491 の配送失敗 2 種。仮称）。ほかの種類は各 TASK が足す。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum AuditEventKind {
    RegisterOk,
    LoginOk,
    TokenIssued,
    TokenRefreshed,
    SessionRevoked,
    /// 未知のハンドル。`auth_rejected:unknown_handle` との関係は未決。
    LoginStartUnknownHandle,
    /// 別の人の passkey での署名（AAUD-5）。
    AuthPrincipalMismatch,
    /// 不正な passkey の試行（TASK-601。コードは仮称で、`auth_rejected:*` との関係は未決）。
    FailedAttemptInvalidPasskey,
    /// 期限切れのコードの試行（TASK-601。仮称）。
    FailedAttemptExpiredCode,
    /// 再利用の検知（TASK-601。仮称。`code_replay`・AAUD-8 との関係は未決）。
    FailedAttemptReuseDetected,
    /// 通知の配送が事業者に拒否された（TASK-491 2/6。仮称）。通知の種類は detail。
    NoticeDeliveryRejected,
    /// 通知の配送が時間切れになった（TASK-491 2/6。仮称）。
    NoticeDeliveryTimeout,
    /// 再招待の発行（TASK-456 3/8。仮称）。確認の 3 項目を持つ。
    ReinviteIssued,
}

impl AuditEventKind {
    pub(crate) const ALL: [Self; 13] = [
        Self::RegisterOk,
        Self::LoginOk,
        Self::TokenIssued,
        Self::TokenRefreshed,
        Self::SessionRevoked,
        Self::LoginStartUnknownHandle,
        Self::AuthPrincipalMismatch,
        Self::FailedAttemptInvalidPasskey,
        Self::FailedAttemptExpiredCode,
        Self::FailedAttemptReuseDetected,
        Self::NoticeDeliveryRejected,
        Self::NoticeDeliveryTimeout,
        Self::ReinviteIssued,
    ];

    /// 種類の区分（AAUD-2・AAUD-3）。
    pub(crate) const fn class(self) -> AuditClass {
        match self {
            Self::RegisterOk
            | Self::LoginOk
            | Self::TokenIssued
            | Self::TokenRefreshed
            | Self::SessionRevoked
            | Self::NoticeDeliveryRejected
            | Self::NoticeDeliveryTimeout
            | Self::ReinviteIssued => AuditClass::PrincipalRequired,
            Self::LoginStartUnknownHandle
            | Self::AuthPrincipalMismatch
            | Self::FailedAttemptInvalidPasskey
            | Self::FailedAttemptExpiredCode
            | Self::FailedAttemptReuseDetected => AuditClass::PrincipalAbsent,
        }
    }

    /// 契約へ渡す種別のコード。
    pub(crate) const fn code(self) -> AuditKind {
        match self {
            Self::RegisterOk => code("register_ok"),
            Self::LoginOk => code("login_ok"),
            Self::TokenIssued => code("token_issued"),
            Self::TokenRefreshed => code("token_refreshed"),
            Self::SessionRevoked => code("session_revoked"),
            Self::LoginStartUnknownHandle => code("login_start_unknown_handle"),
            Self::AuthPrincipalMismatch => code("auth_principal_mismatch"),
            Self::FailedAttemptInvalidPasskey => code("failed_attempt:invalid_passkey"),
            Self::FailedAttemptExpiredCode => code("failed_attempt:expired_code"),
            Self::FailedAttemptReuseDetected => code("failed_attempt:reuse_detected"),
            Self::NoticeDeliveryRejected => code("notice:delivery_rejected"),
            Self::NoticeDeliveryTimeout => code("notice:delivery_timeout"),
            Self::ReinviteIssued => code("reinvite_issued"),
        }
    }
}

/// 本人 ID の要否の区分（AAUD-2・AAUD-3。仮称で人の確認待ち）。区分 C は今の列挙に無い。
/// 足す種類も区分を付ける（`class` は網羅の match で、付け忘れはコンパイルで落ちる）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuditClass {
    /// 本人 ID が必須（区分 A。AAUD-2）。
    PrincipalRequired,
    /// 本人 ID を持てない（区分 B。AAUD-3）。
    PrincipalAbsent,
}

/// 追記する 1 件。種類は [`AuditEventKind`] だけで、`AuditKind` を直接渡す口は無い。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuditEvent {
    kind: AuditEventKind,
    entry: NewAuditEntry,
}

impl AuditEvent {
    /// 種類と事象の時刻（UTC Unix ミリ秒。引数で受ける。DPOL-3）から作る。
    pub(crate) fn new(kind: AuditEventKind, at_ms: i64) -> Self {
        Self {
            kind,
            entry: NewAuditEntry::new(kind.code(), at_ms),
        }
    }

    #[must_use]
    pub(crate) fn with_actor(mut self, actor: AuditActor) -> Self {
        self.entry = self.entry.with_actor(actor);
        self
    }

    #[must_use]
    pub(crate) fn with_target(mut self, target: AuditTarget) -> Self {
        self.entry = self.entry.with_target(target);
        self
    }

    #[must_use]
    pub(crate) fn with_detail(mut self, detail: AuditDetail) -> Self {
        self.entry = self.entry.with_detail(detail);
        self
    }

    #[must_use]
    pub(crate) fn with_source(mut self, source: AuditSource) -> Self {
        self.entry = self.entry.with_source(source);
        self
    }

    #[must_use]
    pub(crate) fn with_issuance(mut self, issuance: AuditIssuance) -> Self {
        self.entry = self.entry.with_issuance(issuance);
        self
    }

    pub(crate) fn kind(&self) -> AuditEventKind {
        self.kind
    }

    pub(crate) fn entry(&self) -> &NewAuditEntry {
        &self.entry
    }
}

/// `AuditStore` の上の書き手。1 件 = 1 回の追記で、誤りはそのまま返し再試行しない（AUDB-28）。
pub(crate) struct AuditWriter<S: AuditStore> {
    store: S,
}

impl<S: AuditStore> AuditWriter<S> {
    pub(crate) fn new(store: S) -> Self {
        Self { store }
    }

    /// 1 件を追記する。ほかの口（イベント送出・ログ）は呼ばない。
    pub(crate) fn record<'a>(
        &'a self,
        event: &'a AuditEvent,
    ) -> impl Future<Output = Result<(), StoreError>> + Send + 'a {
        self.store.append_audit_entry(event.entry())
    }
}

impl<S: AuditStore> fmt::Debug for AuditWriter<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuditWriter(..)")
    }
}

#[cfg(test)]
mod test_support {
    use std::future::Future;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use super::*;
    use crate::db_contract::PrincipalId;

    pub(super) fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    /// 受け取った追記と、返す結果を持つ模擬（〔モック〕。契約の充足の根拠にしない）。
    #[derive(Clone)]
    pub(super) struct Mock {
        pub(super) seen: Arc<Mutex<Vec<NewAuditEntry>>>,
        result: Result<(), StoreError>,
    }

    impl Mock {
        pub(super) fn new(result: Result<(), StoreError>) -> Self {
            Self {
                seen: Arc::new(Mutex::new(Vec::new())),
                result,
            }
        }
    }

    impl AuditStore for Mock {
        fn append_audit_entry(
            &self,
            entry: &NewAuditEntry,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            self.seen.lock().unwrap().push(entry.clone());
            std::future::ready(self.result)
        }
    }

    pub(super) fn pid() -> PrincipalId {
        PrincipalId::new(vec![1, 2]).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{Mock, block_on, pid};
    use super::*;
    use crate::db_contract::Rejection;
    use std::collections::HashSet;

    #[test]
    fn codes_are_valid_and_unique() {
        let set: HashSet<&str> = AuditEventKind::ALL
            .iter()
            .map(|k| k.code().as_str())
            .collect();
        assert_eq!(set.len(), AuditEventKind::ALL.len());
    }

    #[test]
    fn all_is_exhaustive() {
        // 列挙子を足すとここがコンパイルで落ち、ALL の直し忘れに気付ける。
        for k in AuditEventKind::ALL {
            match k {
                AuditEventKind::RegisterOk
                | AuditEventKind::LoginOk
                | AuditEventKind::TokenIssued
                | AuditEventKind::TokenRefreshed
                | AuditEventKind::SessionRevoked
                | AuditEventKind::LoginStartUnknownHandle
                | AuditEventKind::AuthPrincipalMismatch
                | AuditEventKind::FailedAttemptInvalidPasskey
                | AuditEventKind::FailedAttemptExpiredCode
                | AuditEventKind::FailedAttemptReuseDetected
                | AuditEventKind::NoticeDeliveryRejected
                | AuditEventKind::NoticeDeliveryTimeout
                | AuditEventKind::ReinviteIssued => {}
            }
        }
        assert_eq!(AuditEventKind::ALL.len(), 13);
    }

    #[test]
    fn unknown_handle_and_mismatch_are_distinct() {
        // AAUD-5
        assert_ne!(
            AuditEventKind::LoginStartUnknownHandle.code(),
            AuditEventKind::AuthPrincipalMismatch.code()
        );
    }

    #[test]
    fn record_appends_once_with_fields() {
        let m = Mock::new(Ok(()));
        let w = AuditWriter::new(m.clone());
        let peer = "192.0.2.7".parse().unwrap();
        let ev = AuditEvent::new(AuditEventKind::SessionRevoked, 10)
            .with_actor(AuditActor::Principal(pid()))
            .with_target(AuditTarget::Principal(pid()))
            .with_detail(AuditDetail::new("user_request").unwrap())
            .with_source(AuditSource::new(peer, None));
        block_on(w.record(&ev)).unwrap();
        let seen = m.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let e = &seen[0];
        assert_eq!(e.kind(), AuditEventKind::SessionRevoked.code());
        assert_eq!(e.actor(), Some(&AuditActor::Principal(pid())));
        assert_eq!(e.target(), Some(&AuditTarget::Principal(pid())));
        assert_eq!(e.detail().map(|d| d.as_str()), Some("user_request"));
        assert_eq!(e.source().map(|s| s.peer()), Some(peer));
        assert_eq!(e.at_ms(), 10);
        assert_eq!(ev.kind(), AuditEventKind::SessionRevoked);
    }

    #[test]
    fn record_bare_event() {
        // AAUD-3: 本人を持てない事象は種類と時刻だけで書く。
        let m = Mock::new(Ok(()));
        let w = AuditWriter::new(m.clone());
        block_on(w.record(&AuditEvent::new(AuditEventKind::LoginStartUnknownHandle, 5))).unwrap();
        let seen = m.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].actor().is_none() && seen[0].target().is_none());
        assert_eq!(seen[0].at_ms(), 5);
    }

    #[test]
    fn record_propagates_error_without_retry() {
        // AUDB-28
        for err in [
            StoreError::Retryable,
            StoreError::Unknown,
            StoreError::Rejected(Rejection::Expired),
        ] {
            let m = Mock::new(Err(err));
            let w = AuditWriter::new(m.clone());
            let got = block_on(w.record(&AuditEvent::new(AuditEventKind::LoginOk, 1)));
            assert_eq!(got, Err(err));
            assert_eq!(m.seen.lock().unwrap().len(), 1);
        }
    }

    #[test]
    fn debug_hides_values() {
        let w = AuditWriter::new(Mock::new(Ok(())));
        assert_eq!(format!("{w:?}"), "AuditWriter(..)");
        let ev = AuditEvent::new(AuditEventKind::LoginOk, 1)
            .with_actor(AuditActor::Principal(pid()))
            .with_source(AuditSource::new("192.0.2.7".parse().unwrap(), None));
        let s = format!("{ev:?}");
        assert!(!s.contains("192.0.2.7") && s.contains("PrincipalId(..)"));
    }
}
