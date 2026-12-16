//! トークンの発行・更新とセッション失効の記録の作り方（TASK-477 4/8。AAUD-2・AAUD-4・AAUD-42）。
//!
//! 発行・更新は本人 ID・クライアント ID・`sid`・認証イベント ID（内部の値と sector ごとの値の対）を全て必須の引数にし（時刻は共通）、
//! 欠けた組は作れない。失効は本人を対象に置き、actor は付けない（失効は運用でも起こる。AAUD-14。
//! actor と原因別の数え方は TASK-484）。書く経路（HOST-11・AAUD-9）は未決で、作り方だけを置く。名前はすべて仮称。

use super::{AuditEvent, AuditEventKind};
use crate::db_contract::{AuditActor, AuditIssuance, AuditTarget, PrincipalId};

impl AuditEvent {
    /// トークンの発行（区分 A。AAUD-2）。
    pub(crate) fn token_issued(
        principal: PrincipalId,
        issuance: AuditIssuance,
        at_ms: i64,
    ) -> Self {
        Self::new(AuditEventKind::TokenIssued, at_ms)
            .with_actor(AuditActor::Principal(principal))
            .with_issuance(issuance)
    }

    /// トークンの更新（区分 A。AAUD-2）。
    pub(crate) fn token_refreshed(
        principal: PrincipalId,
        issuance: AuditIssuance,
        at_ms: i64,
    ) -> Self {
        Self::new(AuditEventKind::TokenRefreshed, at_ms)
            .with_actor(AuditActor::Principal(principal))
            .with_issuance(issuance)
    }

    /// セッションの失効（区分 A。AAUD-2）。本人は対象に置く。
    pub(crate) fn session_revoked(principal: PrincipalId, at_ms: i64) -> Self {
        Self::new(AuditEventKind::SessionRevoked, at_ms)
            .with_target(AuditTarget::Principal(principal))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_writer::AuditWriter;
    use crate::audit_writer::test_support::{Mock, block_on, pid};
    use crate::db_contract::{
        AuditAuthnEventId, AuditAuthnEventPair, AuditClientId, AuditSectorAuthnEventId, AuditSid,
    };
    use std::collections::HashMap;

    fn iss() -> AuditIssuance {
        AuditIssuance::new(
            AuditClientId::new(vec![1, 1]).unwrap(),
            AuditSid::new(vec![2, 2]).unwrap(),
            AuditAuthnEventPair::new(
                AuditAuthnEventId::new(vec![3, 3]).unwrap(),
                AuditSectorAuthnEventId::new(vec![4, 4]).unwrap(),
            ),
        )
    }

    #[test]
    fn issue_and_refresh_carry_five_items() {
        for (ev, kind) in [
            (
                AuditEvent::token_issued(pid(), iss(), 7),
                AuditEventKind::TokenIssued,
            ),
            (
                AuditEvent::token_refreshed(pid(), iss(), 7),
                AuditEventKind::TokenRefreshed,
            ),
        ] {
            let e = ev.entry();
            assert_eq!(ev.kind(), kind);
            assert_eq!(e.kind(), kind.code());
            assert_eq!(e.actor(), Some(&AuditActor::Principal(pid())));
            assert_eq!(e.issuance(), Some(&iss()));
            // AAUD-4: 内部の値と sector ごとの値の両方を持つ。
            let pair = e.issuance().unwrap().auth_event();
            assert_eq!(pair.internal().as_bytes(), [3, 3]);
            assert_eq!(pair.sector().as_bytes(), [4, 4]);
            assert_eq!(e.at_ms(), 7);
        }
    }

    #[test]
    fn revoke_targets_principal_without_actor() {
        let ev = AuditEvent::session_revoked(pid(), 9);
        let e = ev.entry();
        assert_eq!(ev.kind(), AuditEventKind::SessionRevoked);
        assert_eq!(e.kind(), AuditEventKind::SessionRevoked.code());
        assert_eq!(e.target(), Some(&AuditTarget::Principal(pid())));
        assert!(e.actor().is_none() && e.issuance().is_none());
        assert_eq!(e.at_ms(), 9);
    }

    #[test]
    fn class_a_always_has_principal() {
        // AAUD-2 の第 2 文: 本人を特定できる種類で、本人 ID が無い件数は 0。
        let events = [
            AuditEvent::register_ok(pid(), 1),
            AuditEvent::login_ok(pid(), 1),
            AuditEvent::token_issued(pid(), iss(), 1),
            AuditEvent::token_refreshed(pid(), iss(), 1),
            AuditEvent::session_revoked(pid(), 1),
        ];
        let missing = events
            .iter()
            .filter(|ev| {
                let e = ev.entry();
                let actor = matches!(e.actor(), Some(AuditActor::Principal(_)));
                let target = matches!(e.target(), Some(AuditTarget::Principal(_)));
                !(actor || target)
            })
            .count();
        assert_eq!(missing, 0);
    }

    #[test]
    fn counts_match_records_per_kind() {
        // 小さな規模の件数の一致（〔モック〕。100 人分の再現は 6/8、全種類の検査は 7/8）。
        let m = Mock::new(Ok(()));
        let w = AuditWriter::new(m.clone());
        let plan: [(AuditEventKind, usize); 3] = [
            (AuditEventKind::TokenIssued, 4),
            (AuditEventKind::TokenRefreshed, 6),
            (AuditEventKind::SessionRevoked, 2),
        ];
        for (kind, n) in plan {
            for i in 0..n {
                let at = i64::try_from(i).unwrap();
                let ev = match kind {
                    AuditEventKind::TokenIssued => AuditEvent::token_issued(pid(), iss(), at),
                    AuditEventKind::TokenRefreshed => AuditEvent::token_refreshed(pid(), iss(), at),
                    _ => AuditEvent::session_revoked(pid(), at),
                };
                block_on(w.record(&ev)).unwrap();
            }
        }
        let mut counts: HashMap<&'static str, usize> = HashMap::new();
        for e in m.seen.lock().unwrap().iter() {
            *counts.entry(e.kind().as_str()).or_default() += 1;
        }
        assert_eq!(counts.len(), plan.len());
        for (kind, n) in plan {
            assert_eq!(counts.get(kind.code().as_str()), Some(&n));
        }
    }

    #[test]
    fn debug_hides_values() {
        let s = format!("{:?}", AuditEvent::token_issued(pid(), iss(), 1));
        for w in [
            "PrincipalId(..)",
            "AuditClientId(..)",
            "AuditSid(..)",
            "AuditAuthnEventId(..)",
            "AuditSectorAuthnEventId(..)",
        ] {
            assert!(s.contains(w), "{w}");
        }
    }
}
