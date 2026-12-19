//! 本人への通知の配送失敗の記録（TASK-491 2/6。AAUD-40・AAUD-2・AAUD-32・HOST-13）。
//!
//! 1 件は通知の種類・時刻・本人の内部 ID・失敗の種類の 4 項目だけを持つ。失敗の種類は種別、
//! 通知の種類は detail に載せる。宛先・本文・事業者の応答文・接続元は受けない（SECR-23）。
//! 本人は対象に置き、actor は付けない（配送の失敗を本人の行為に見せない）。
//! 追記は `AuditWriter::record` を使う。再送・運用担当への知らせ・元の操作との関係は後続の段で扱う。
//! 名前・コードはすべて仮称で人の確認待ち。〔モック〕の試験は AAUD-40 の充足の根拠にならない（ACPT-7・CG-2）。

use super::{AuditEvent, AuditEventKind};
use crate::db_contract::{AuditDetail, AuditTarget, PrincipalId};

const fn detail(c: &'static str) -> AuditDetail {
    match AuditDetail::new(c) {
        Some(d) => d,
        None => panic!("invalid audit detail code"),
    }
}

/// 本人への通知の種類（AAUD-40 の列挙）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum PrincipalNotice {
    Recovery,
    PasskeyAdded,
    PasskeyDeleted,
    Reinvite,
    AgentApproved,
    AgentRevoked,
    FailureThreshold,
    CounterRegression,
}

impl PrincipalNotice {
    pub(crate) const ALL: [Self; 8] = [
        Self::Recovery,
        Self::PasskeyAdded,
        Self::PasskeyDeleted,
        Self::Reinvite,
        Self::AgentApproved,
        Self::AgentRevoked,
        Self::FailureThreshold,
        Self::CounterRegression,
    ];

    /// detail に載せるコード。
    pub(crate) const fn detail(self) -> AuditDetail {
        match self {
            Self::Recovery => detail("notice_recovery"),
            Self::PasskeyAdded => detail("notice_passkey_added"),
            Self::PasskeyDeleted => detail("notice_passkey_deleted"),
            Self::Reinvite => detail("notice_reinvite"),
            Self::AgentApproved => detail("notice_agent_approved"),
            Self::AgentRevoked => detail("notice_agent_revoked"),
            Self::FailureThreshold => detail("notice_failure_threshold"),
            Self::CounterRegression => detail("notice_counter_regression"),
        }
    }
}

/// 配送の失敗の種類。応答文・宛先は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum NoticeDeliveryFailure {
    Rejected,
    Timeout,
}

impl NoticeDeliveryFailure {
    pub(crate) const ALL: [Self; 2] = [Self::Rejected, Self::Timeout];

    pub(crate) const fn event_kind(self) -> AuditEventKind {
        match self {
            Self::Rejected => AuditEventKind::NoticeDeliveryRejected,
            Self::Timeout => AuditEventKind::NoticeDeliveryTimeout,
        }
    }
}

impl AuditEvent {
    /// 通知の配送失敗（区分 A。AAUD-40）。本人は対象に置き、actor は付けない。
    pub(crate) fn notice_delivery_failed(
        notice: PrincipalNotice,
        failure: NoticeDeliveryFailure,
        principal: PrincipalId,
        at_ms: i64,
    ) -> Self {
        Self::new(failure.event_kind(), at_ms)
            .with_target(AuditTarget::Principal(principal))
            .with_detail(notice.detail())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_writer::test_support::{Mock, block_on, pid};
    use crate::audit_writer::{AuditClass, AuditWriter};
    use crate::db_contract::{AuditKind, Rejection, StoreError};
    use std::collections::{HashMap, HashSet};

    #[test]
    fn four_items_for_every_pair() {
        // AAUD-40: 通知の種類・時刻・本人・失敗の種類。
        for n in PrincipalNotice::ALL {
            for f in NoticeDeliveryFailure::ALL {
                let ev = AuditEvent::notice_delivery_failed(n, f, pid(), 77);
                let e = ev.entry();
                assert_eq!(ev.kind(), f.event_kind());
                assert_eq!(e.kind(), f.event_kind().code());
                assert_eq!(e.detail(), Some(n.detail()));
                assert_eq!(e.target(), Some(&AuditTarget::Principal(pid())));
                assert_eq!(e.at_ms(), 77);
                assert!(e.actor().is_none() && e.source().is_none() && e.issuance().is_none());
                assert_eq!(ev.kind().class(), AuditClass::PrincipalRequired);
            }
        }
    }

    #[test]
    fn codes_are_unique_and_distinct_from_other_kinds() {
        let d: HashSet<&str> = PrincipalNotice::ALL
            .iter()
            .map(|n| n.detail().as_str())
            .collect();
        assert_eq!(d.len(), PrincipalNotice::ALL.len());
        let k: HashSet<&str> = NoticeDeliveryFailure::ALL
            .iter()
            .map(|f| f.event_kind().code().as_str())
            .collect();
        assert_eq!(k.len(), NoticeDeliveryFailure::ALL.len());
        for other in AuditEventKind::ALL {
            if !NoticeDeliveryFailure::ALL
                .iter()
                .any(|f| f.event_kind() == other)
            {
                assert!(!k.contains(other.code().as_str()));
            }
        }
    }

    #[test]
    fn counts_per_kind_and_detail_match_occurrences() {
        // AAUD-40: ほかの種類と区別して数えられる。
        let m = Mock::new(Ok(()));
        let w = AuditWriter::new(m.clone());
        let mut want: HashMap<(AuditKind, &'static str), usize> = HashMap::new();
        let mut i = 0usize;
        for n in PrincipalNotice::ALL {
            for f in NoticeDeliveryFailure::ALL {
                i += 1;
                for t in 0..i {
                    let at = i64::try_from(t).unwrap();
                    let ev = AuditEvent::notice_delivery_failed(n, f, pid(), at);
                    block_on(w.record(&ev)).unwrap();
                    block_on(w.record(&AuditEvent::login_ok(pid(), at))).unwrap();
                }
                want.insert((f.event_kind().code(), n.detail().as_str()), i);
            }
        }
        let mut got: HashMap<(AuditKind, &'static str), usize> = HashMap::new();
        for e in m.seen.lock().unwrap().iter() {
            if let Some(d) = e.detail() {
                *got.entry((e.kind(), d.as_str())).or_default() += 1;
            }
        }
        assert_eq!(got, want);
    }

    #[test]
    fn record_propagates_error_once() {
        // AUDB-28
        for err in [
            StoreError::Retryable,
            StoreError::Unknown,
            StoreError::Rejected(Rejection::Expired),
        ] {
            let m = Mock::new(Err(err));
            let w = AuditWriter::new(m.clone());
            let ev = AuditEvent::notice_delivery_failed(
                PrincipalNotice::Recovery,
                NoticeDeliveryFailure::Timeout,
                pid(),
                1,
            );
            assert_eq!(block_on(w.record(&ev)), Err(err));
            assert_eq!(m.seen.lock().unwrap().len(), 1);
        }
    }

    #[test]
    fn principal_is_never_missing_and_debug_hides_it() {
        let ev = AuditEvent::notice_delivery_failed(
            PrincipalNotice::Reinvite,
            NoticeDeliveryFailure::Rejected,
            pid(),
            1,
        );
        assert!(!ev.lacks_required_principal());
        assert!(
            AuditEvent::new(AuditEventKind::NoticeDeliveryRejected, 1).lacks_required_principal()
        );
        let s = format!("{ev:?}");
        assert!(s.contains("PrincipalId(..)"));
    }
}
