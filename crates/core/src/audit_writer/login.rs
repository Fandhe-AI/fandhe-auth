//! 登録・ログイン系の記録の作り方（TASK-477 3/8。AAUD-1・AAUD-2・AAUD-3・AAUD-5）。
//!
//! 区分 A（登録・ログイン成功）は本人 ID を引数で必須にし、区分 B（未知のハンドル・別の人の
//! passkey）は本人 ID・ハンドル・credential を受けない（HOST-10・HOST-13・AAUD-30・SECR-23）。
//! 記録の区別を外への応答の区別にしない（AAUD-5。応答の統一は THRT-25）。
//! 書く経路（HOST-11・AAUD-9）は未決で、ここでは `AuditEvent` を作る口だけを置く。名前はすべて仮称。

use super::{AuditEvent, AuditEventKind};
use crate::db_contract::{AuditActor, PrincipalId};

impl AuditEvent {
    /// 登録の成功（区分 A。AAUD-2）。
    pub(crate) fn register_ok(principal: PrincipalId, at_ms: i64) -> Self {
        Self::new(AuditEventKind::RegisterOk, at_ms).with_actor(AuditActor::Principal(principal))
    }

    /// ログインの成功（区分 A。AAUD-2）。
    pub(crate) fn login_ok(principal: PrincipalId, at_ms: i64) -> Self {
        Self::new(AuditEventKind::LoginOk, at_ms).with_actor(AuditActor::Principal(principal))
    }

    /// 未知のハンドルでのログイン開始（区分 B。AAUD-3・AAUD-5）。ハンドルの値は受けない。
    pub(crate) fn login_start_unknown_handle(at_ms: i64) -> Self {
        Self::new(AuditEventKind::LoginStartUnknownHandle, at_ms)
    }

    /// 別の人の passkey での署名（区分 B。AAUD-3・AAUD-5）。
    pub(crate) fn auth_principal_mismatch(at_ms: i64) -> Self {
        Self::new(AuditEventKind::AuthPrincipalMismatch, at_ms)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::future::Future;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use super::*;
    use crate::audit_writer::AuditWriter;
    use crate::db_contract::{AuditStore, NewAuditEntry, StoreError};

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    /// 受け取った追記を貯める模擬（〔モック〕。契約の充足の根拠にしない）。
    #[derive(Clone, Default)]
    struct Mock {
        seen: Arc<Mutex<Vec<NewAuditEntry>>>,
    }

    impl AuditStore for Mock {
        fn append_audit_entry(
            &self,
            entry: &NewAuditEntry,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            self.seen.lock().unwrap().push(entry.clone());
            std::future::ready(Ok(()))
        }
    }

    fn pid() -> PrincipalId {
        PrincipalId::new(vec![1, 2]).unwrap()
    }

    #[test]
    fn class_a_carries_principal() {
        for (ev, kind) in [
            (
                AuditEvent::register_ok(pid(), 7),
                AuditEventKind::RegisterOk,
            ),
            (AuditEvent::login_ok(pid(), 7), AuditEventKind::LoginOk),
        ] {
            assert_eq!(ev.kind(), kind);
            assert_eq!(ev.entry().kind(), kind.code());
            assert_eq!(ev.entry().actor(), Some(&AuditActor::Principal(pid())));
            assert_eq!(ev.entry().at_ms(), 7);
        }
    }

    #[test]
    fn class_b_has_only_kind_and_time() {
        // AAUD-3
        for (ev, kind) in [
            (
                AuditEvent::login_start_unknown_handle(9),
                AuditEventKind::LoginStartUnknownHandle,
            ),
            (
                AuditEvent::auth_principal_mismatch(9),
                AuditEventKind::AuthPrincipalMismatch,
            ),
        ] {
            let e = ev.entry();
            assert_eq!(ev.kind(), kind);
            assert_eq!(e.kind(), kind.code());
            assert!(e.actor().is_none() && e.target().is_none() && e.detail().is_none());
            assert_eq!(e.at_ms(), 9);
        }
    }

    #[test]
    fn failure_kinds_are_distinct() {
        // AAUD-5
        assert_ne!(
            AuditEvent::login_start_unknown_handle(1).entry().kind(),
            AuditEvent::auth_principal_mismatch(1).entry().kind()
        );
    }

    #[test]
    fn counts_match_records_per_kind() {
        // 小さな規模の件数の一致（〔モック〕。100 人分の再現と全種類の検査は 6/8・7/8）。
        let m = Mock::default();
        let w = AuditWriter::new(m.clone());
        let plan: [(AuditEventKind, usize); 4] = [
            (AuditEventKind::RegisterOk, 3),
            (AuditEventKind::LoginOk, 5),
            (AuditEventKind::LoginStartUnknownHandle, 2),
            (AuditEventKind::AuthPrincipalMismatch, 4),
        ];
        for (kind, n) in plan {
            for i in 0..n {
                let at = i64::try_from(i).unwrap();
                let ev = match kind {
                    AuditEventKind::RegisterOk => AuditEvent::register_ok(pid(), at),
                    AuditEventKind::LoginOk => AuditEvent::login_ok(pid(), at),
                    AuditEventKind::LoginStartUnknownHandle => {
                        AuditEvent::login_start_unknown_handle(at)
                    }
                    _ => AuditEvent::auth_principal_mismatch(at),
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
    fn debug_hides_principal() {
        let s = format!("{:?}", AuditEvent::login_ok(pid(), 1));
        assert!(s.contains("PrincipalId(..)"));
    }
}
