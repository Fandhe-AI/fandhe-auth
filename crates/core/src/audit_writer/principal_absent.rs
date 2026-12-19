//! 本人 ID を持てない事象の記録（TASK-477 5/8。AAUD-3・AAUD-2・AAUD-5）。
//!
//! 区分 B は種類と時刻だけで 1 件ずつ残す。本人 ID・ハンドル・client_id・secret・credential・
//! 自由な文字列は受けない（HOST-10・HOST-13・SECR-23）。区分 B の欠けは AAUD-2 の欠けに数えない。
//! 書く経路は結線しない。種類の定義（クライアント認証の失敗は TASK-479、エージェント側は TASK-484）はそちらに任せる。
//! 名前はすべて仮称で人の確認待ち。

use super::{AuditClass, AuditEvent, AuditEventKind};
use crate::db_contract::{AuditActor, AuditTarget};

impl AuditEvent {
    /// 区分 B の種類を種類と時刻だけで作る。区分 A の種類には `None`（AAUD-3）。
    pub(crate) fn principal_absent(kind: AuditEventKind, at_ms: i64) -> Option<Self> {
        match kind.class() {
            AuditClass::PrincipalAbsent => Some(Self::new(kind, at_ms)),
            AuditClass::PrincipalRequired => None,
        }
    }

    /// 区分 A で本人 ID を持たないときだけ真（AAUD-2 の欠け）。区分 B は常に偽（AAUD-3）。
    pub(crate) fn lacks_required_principal(&self) -> bool {
        match self.kind().class() {
            AuditClass::PrincipalAbsent => false,
            AuditClass::PrincipalRequired => {
                let e = self.entry();
                !(matches!(e.actor(), Some(AuditActor::Principal(_)))
                    || matches!(e.target(), Some(AuditTarget::Principal(_))))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_writer::AuditWriter;
    use crate::audit_writer::failed_attempt::FailedAttempt;
    use crate::audit_writer::notice_delivery::{NoticeDeliveryFailure, PrincipalNotice};
    use crate::audit_writer::test_support::{Mock, block_on, pid};
    use crate::db_contract::{AuditKind, Rejection, StoreError};
    use std::collections::HashMap;

    fn class_b() -> Vec<AuditEventKind> {
        AuditEventKind::ALL
            .into_iter()
            .filter(|k| k.class() == AuditClass::PrincipalAbsent)
            .collect()
    }

    #[test]
    fn class_covers_all_kinds() {
        // AAUD-2・AAUD-3
        use AuditEventKind::*;
        assert_eq!(
            class_b(),
            vec![
                LoginStartUnknownHandle,
                AuthPrincipalMismatch,
                FailedAttemptInvalidPasskey,
                FailedAttemptExpiredCode,
                FailedAttemptReuseDetected
            ]
        );
        assert_eq!(AuditEventKind::ALL.len() - class_b().len(), 7);
    }

    #[test]
    fn principal_absent_rejects_class_a() {
        for k in AuditEventKind::ALL {
            let got = AuditEvent::principal_absent(k, 1);
            assert_eq!(got.is_some(), k.class() == AuditClass::PrincipalAbsent);
        }
    }

    #[test]
    fn principal_absent_has_only_kind_and_time() {
        // AAUD-3・HOST-13
        for k in class_b() {
            let ev = AuditEvent::principal_absent(k, 42).unwrap();
            let e = ev.entry();
            assert_eq!(ev.kind(), k);
            assert_eq!(e.kind(), k.code());
            assert_eq!(e.at_ms(), 42);
            assert!(e.actor().is_none() && e.target().is_none() && e.detail().is_none());
            assert!(e.issuance().is_none() && e.source().is_none());
        }
    }

    #[test]
    fn existing_class_b_constructors_match() {
        assert_eq!(
            AuditEvent::login_start_unknown_handle(3),
            AuditEvent::principal_absent(AuditEventKind::LoginStartUnknownHandle, 3).unwrap()
        );
        assert_eq!(
            AuditEvent::auth_principal_mismatch(3),
            AuditEvent::principal_absent(AuditEventKind::AuthPrincipalMismatch, 3).unwrap()
        );
        for a in [
            FailedAttempt::InvalidPasskey,
            FailedAttempt::ExpiredCode,
            FailedAttempt::ReuseDetected,
        ] {
            assert_eq!(
                AuditEvent::failed_attempt(a, 3),
                AuditEvent::principal_absent(a.event_kind(), 3).unwrap()
            );
        }
    }

    #[test]
    fn class_b_is_not_a_principal_gap() {
        // AAUD-2: 区分 B の欠けは数えない。区分 A は本人なしだけが欠け。
        for k in class_b() {
            assert!(!AuditEvent::new(k, 1).lacks_required_principal());
        }
        for ev in [
            AuditEvent::register_ok(pid(), 1),
            AuditEvent::login_ok(pid(), 1),
            AuditEvent::session_revoked(pid(), 1),
            AuditEvent::notice_delivery_failed(
                PrincipalNotice::Recovery,
                NoticeDeliveryFailure::Rejected,
                pid(),
                1,
            ),
        ] {
            assert!(!ev.lacks_required_principal());
        }
        assert!(AuditEvent::new(AuditEventKind::LoginOk, 1).lacks_required_principal());
        assert!(AuditEvent::new(AuditEventKind::SessionRevoked, 1).lacks_required_principal());
    }

    #[test]
    fn class_b_counts_match_occurrences() {
        // AAUD-3: 件数は起こした回数と一致する（回数は試験の任意の値）。
        let m = Mock::new(Ok(()));
        let w = AuditWriter::new(m.clone());
        let mut want: HashMap<AuditKind, usize> = HashMap::new();
        for (i, k) in class_b().into_iter().enumerate() {
            let n = i + 2;
            want.insert(k.code(), n);
            for t in 0..n {
                let ev = AuditEvent::principal_absent(k, 100 + t as i64).unwrap();
                block_on(w.record(&ev)).unwrap();
            }
        }
        let seen = m.seen.lock().unwrap();
        let mut got: HashMap<AuditKind, usize> = HashMap::new();
        for e in seen.iter() {
            *got.entry(e.kind()).or_default() += 1;
            assert!(e.at_ms() >= 100);
        }
        assert_eq!(got, want);
        assert_eq!(seen.len(), want.values().sum::<usize>());
    }

    #[test]
    fn record_failure_propagates_once() {
        // AUDB-28
        let m = Mock::new(Err(StoreError::Rejected(Rejection::Expired)));
        let w = AuditWriter::new(m.clone());
        let ev = AuditEvent::principal_absent(AuditEventKind::AuthPrincipalMismatch, 1).unwrap();
        assert_eq!(
            block_on(w.record(&ev)),
            Err(StoreError::Rejected(Rejection::Expired))
        );
        assert_eq!(m.seen.lock().unwrap().len(), 1);
    }
}
