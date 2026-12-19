//! 再招待の発行の記録（TASK-456 3/8。AAUD-19・HAPR-10・HAPR-9）。
//!
//! 確認の明示・方法・ID を構造化した 3 項目として載せる。注記は判定の関数を通らず、この経路でだけ保存へ届く。
//! 確認が偽なら記録を作らない（`true` を固定で書かない）。actor と対象の本人は必須。
//! 発行そのものと同じ原子的な単位で書く結線は後続の段（TASK-263）。名前・コードは仮称で人の確認待ち（ACPT-7）。

use super::{AuditEvent, AuditEventKind};
use crate::db_contract::{
    AuditActor, AuditConfirmation, AuditConfirmationId, AuditConfirmationMethod, AuditTarget,
    PrincipalId,
};
use crate::host_authorizer::human_approval::HumanConfirmationMethod;
use crate::host_authorizer::reinvite_attestation::ReinviteAttestation;

/// 方法の変換。wildcard なしで、列挙子の追加をコンパイルで気づかせる。
const fn method(m: HumanConfirmationMethod) -> AuditConfirmationMethod {
    match m {
        HumanConfirmationMethod::InPerson => AuditConfirmationMethod::InPerson,
        HumanConfirmationMethod::Phone => AuditConfirmationMethod::Phone,
        HumanConfirmationMethod::VideoCall => AuditConfirmationMethod::VideoCall,
    }
}

impl AuditEvent {
    /// 再招待の発行の記録（区分 A。AAUD-19）。`human_confirmed` が偽なら `None`。
    pub(crate) fn reinvite_issued(
        actor: PrincipalId,
        target: PrincipalId,
        human_confirmed: bool,
        attestation: &ReinviteAttestation,
        at_ms: i64,
    ) -> Option<Self> {
        if !human_confirmed {
            return None;
        }
        // 検証済みの ID は同じ規則を満たす。満たさなければ記録を作らない。
        let id = AuditConfirmationId::new(attestation.id().as_str())?;
        Some(
            Self::new(AuditEventKind::ReinviteIssued, at_ms)
                .with_actor(AuditActor::Principal(actor))
                .with_target(AuditTarget::Principal(target))
                .with_confirmation(AuditConfirmation::new(
                    human_confirmed,
                    method(attestation.method()),
                    id,
                )),
        )
    }

    #[must_use]
    pub(crate) fn with_confirmation(mut self, c: AuditConfirmation) -> Self {
        self.entry = self.entry.with_confirmation(c);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_writer::test_support::{Mock, block_on, pid};
    use crate::audit_writer::{AuditClass, AuditWriter};
    use crate::db_contract::{Rejection, StoreError};
    use crate::host_authorizer::reinvite_attestation::AttestationId;

    const ALL: [HumanConfirmationMethod; 3] = [
        HumanConfirmationMethod::InPerson,
        HumanConfirmationMethod::Phone,
        HumanConfirmationMethod::VideoCall,
    ];

    fn att(m: HumanConfirmationMethod, id: &str) -> ReinviteAttestation {
        ReinviteAttestation::new(m, AttestationId::new(id).unwrap())
    }

    fn other() -> PrincipalId {
        PrincipalId::new(vec![9]).unwrap()
    }

    #[test]
    fn aaud_19_three_items_for_every_method() {
        for m in ALL {
            let ev =
                AuditEvent::reinvite_issued(pid(), other(), true, &att(m, "id-1"), 33).unwrap();
            let e = ev.entry();
            assert_eq!(ev.kind(), AuditEventKind::ReinviteIssued);
            assert_eq!(ev.kind().class(), AuditClass::PrincipalRequired);
            assert_eq!(e.kind().as_str(), "reinvite_issued");
            assert_eq!(e.actor(), Some(&AuditActor::Principal(pid())));
            assert_eq!(e.target(), Some(&AuditTarget::Principal(other())));
            let c = e.confirmation().unwrap();
            assert!(c.confirmed());
            assert_eq!(c.method(), method(m));
            assert_eq!(c.id().as_str(), "id-1");
            assert_eq!(e.at_ms(), 33);
            assert!(e.detail().is_none() && e.source().is_none() && e.issuance().is_none());
        }
    }

    #[test]
    fn methods_map_to_distinct_values() {
        let v: Vec<_> = ALL.into_iter().map(method).collect();
        assert_ne!(v[0], v[1]);
        assert_ne!(v[1], v[2]);
        assert_ne!(v[0], v[2]);
    }

    #[test]
    fn unconfirmed_makes_no_record_and_appends_nothing() {
        let m = Mock::new(Ok(()));
        let w = AuditWriter::new(m.clone());
        let ev = AuditEvent::reinvite_issued(
            pid(),
            other(),
            false,
            &att(HumanConfirmationMethod::Phone, "x"),
            1,
        );
        assert!(ev.is_none());
        if let Some(ev) = ev {
            block_on(w.record(&ev)).unwrap();
        }
        assert!(m.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn id_acceptance_matches_attestation_id() {
        for b in 0u8..=0x7f {
            let s = char::from(b).to_string();
            assert_eq!(
                AttestationId::new(&s).is_ok(),
                AuditConfirmationId::new(&s).is_some()
            );
        }
        for n in [0usize, 1, 64, 65] {
            let s = "a".repeat(n);
            assert_eq!(
                AttestationId::new(&s).is_ok(),
                AuditConfirmationId::new(&s).is_some()
            );
        }
    }

    #[test]
    fn debug_hides_id() {
        let ev = AuditEvent::reinvite_issued(
            pid(),
            other(),
            true,
            &att(HumanConfirmationMethod::InPerson, "SeCrEt-77"),
            1,
        )
        .unwrap();
        for s in [format!("{ev:?}"), format!("{ev:#?}")] {
            assert!(!s.contains("SeCrEt") && !s.contains("77"), "{s}");
        }
    }

    #[test]
    fn record_appends_once_and_propagates_error() {
        let ok = Mock::new(Ok(()));
        let w = AuditWriter::new(ok.clone());
        let ev = AuditEvent::reinvite_issued(
            pid(),
            other(),
            true,
            &att(HumanConfirmationMethod::VideoCall, "a"),
            1,
        )
        .unwrap();
        block_on(w.record(&ev)).unwrap();
        assert_eq!(ok.seen.lock().unwrap().len(), 1);
        for err in [
            StoreError::Retryable,
            StoreError::Unknown,
            StoreError::Rejected(Rejection::Expired),
        ] {
            let m = Mock::new(Err(err));
            let w = AuditWriter::new(m.clone());
            assert_eq!(block_on(w.record(&ev)), Err(err));
            assert_eq!(m.seen.lock().unwrap().len(), 1);
        }
    }
}
