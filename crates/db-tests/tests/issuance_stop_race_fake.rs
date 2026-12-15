//! 停止（削除）の確定と別クライアントの発行の競合ケース（TASK-615 5/6。AUDB-67 (c)）を、試験専用の偽の実装で確かめる。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は〔モック〕で、`AUDB-67` の確定の根拠にしない（ACPT-7）。
//! 6/6: 4 通り (a)〜(d) を `RVPG-25` の前提として一式で流す入口（`RECORD_SUITE`）を持つ。

use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, CredentialRevocation, IssuanceOutcome, IssuanceRequestId,
    IssuanceStore, IssuedClientId, LeasedOutboxNotice, NewIssuance, OutboxEntryId, OutboxSenderId,
    PrincipalId, PrincipalRevocation, PrincipalSessionsRevocation, Recorded, Rejection,
    RevocationStore, SessionRevocation, StoreError,
};
use fandhe_auth_db_tests::contract::{self, issuance::IssuanceStopSeed};
use fandhe_auth_db_tests::runner::{Report, run_cases};
use std::collections::HashSet;
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 確定と発行の振る舞いの差し替え。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    Correct,
    /// 確定の後の発行が `Issued` を返すのに記録しない。
    DropsAfterStop,
    /// 確定が本人の記録を消す。
    StopErasesRecords,
    /// 確定の後の発行を `Rejected` で返し、記録しない。
    RejectsAfterStop,
    /// 確定の後の発行を拒否するのに記録を書く。
    RejectsButRecords,
}

struct Fake {
    variant: Variant,
    seen: Mutex<HashSet<Vec<u8>>>,
    pairs: Mutex<HashSet<(Vec<u8>, Vec<u8>)>>,
    stopped: Mutex<HashSet<Vec<u8>>>,
    known: Mutex<HashSet<Vec<u8>>>,
}

impl Fake {
    fn new(variant: Variant) -> Self {
        Self {
            variant,
            seen: Mutex::default(),
            pairs: Mutex::default(),
            stopped: Mutex::default(),
            known: Mutex::default(),
        }
    }
}

impl IssuanceStore for Fake {
    fn issue_with_request_id(
        &self,
        i: &NewIssuance,
    ) -> impl Future<Output = Result<IssuanceOutcome, StoreError>> + Send {
        let fresh = self
            .seen
            .lock()
            .expect("lock")
            .insert(i.request_id().as_bytes().to_vec());
        if !fresh {
            return std::future::ready(Ok(IssuanceOutcome::AlreadyIssued));
        }
        let p = i.record().principal().as_bytes().to_vec();
        let pair = (p.clone(), i.record().client().as_bytes().to_vec());
        let stopped = self.stopped.lock().expect("lock").contains(&p);
        let result = match (stopped, self.variant) {
            (true, Variant::DropsAfterStop) => Ok(IssuanceOutcome::Issued),
            (true, Variant::RejectsAfterStop) => {
                Err(StoreError::Rejected(Rejection::AlreadyRegistered))
            }
            (true, Variant::RejectsButRecords) => {
                self.pairs.lock().expect("lock").insert(pair);
                Err(StoreError::Rejected(Rejection::AlreadyRegistered))
            }
            _ => {
                self.pairs.lock().expect("lock").insert(pair);
                Ok(IssuanceOutcome::Issued)
            }
        };
        std::future::ready(result)
    }

    fn issuance_exists(
        &self,
        id: &IssuanceRequestId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        std::future::ready(Ok(self.seen.lock().expect("lock").contains(id.as_bytes())))
    }

    fn issued_clients_of_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<IssuedClientId>, StoreError>> + Send {
        let v = self
            .pairs
            .lock()
            .expect("lock")
            .iter()
            .filter(|(p, _)| p.as_slice() == principal.as_bytes())
            .filter_map(|(_, c)| IssuedClientId::new(c.clone()))
            .collect();
        std::future::ready(Ok(v))
    }
}

impl RevocationStore for Fake {
    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_principal_with_notice(
        &self,
        r: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = r.into_parts();
        let p = change.principal().as_bytes().to_vec();
        let res = if self.known.lock().expect("lock").contains(&p) {
            self.stopped.lock().expect("lock").insert(p.clone());
            if self.variant == Variant::StopErasesRecords {
                self.pairs.lock().expect("lock").retain(|(pp, _)| *pp != p);
            }
            Ok(())
        } else {
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        };
        std::future::ready(res)
    }
    fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_credential_with_notice(
        &self,
        _: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl IssuanceStopSeed for Fake {
    fn seed_stop_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.known
            .lock()
            .expect("lock")
            .insert(principal.as_bytes().to_vec());
        std::future::ready(Ok(()))
    }
}

fn run(variant: Variant) -> Report {
    block_on(run_cases(
        "fake",
        || Fake::new(variant),
        &contract::issuance::stop_race_cases(),
    ))
}

fn failed_ids(r: &Report) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = r
        .outcomes
        .iter()
        .filter(|o| o.failure.is_some())
        .map(|o| o.id)
        .collect();
    v.sort_unstable();
    v
}

#[test]
fn correct_store_passes() {
    let r = run(Variant::Correct);
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((r.executed(), r.failed()), (3, 0));
}

#[test]
fn rejecting_after_stop_without_record_passes() {
    let r = run(Variant::RejectsAfterStop);
    assert_eq!((r.executed(), r.failed()), (3, 0));
}

#[test]
fn issued_without_record_after_stop_fails() {
    let r = run(Variant::DropsAfterStop);
    assert_eq!(r.executed(), 3);
    let ids = failed_ids(&r);
    assert!(ids.contains(&"AUDB-67/stop-then-issue"));
    assert!(!ids.contains(&"AUDB-67/issue-then-stop"));
}

#[test]
fn stop_that_erases_records_fails_every_case() {
    let r = run(Variant::StopErasesRecords);
    assert_eq!(
        failed_ids(&r),
        [
            "AUDB-67/issue-then-stop",
            "AUDB-67/stop-race",
            "AUDB-67/stop-then-issue"
        ]
    );
}

#[test]
fn rejected_issue_that_leaves_a_record_fails() {
    let r = run(Variant::RejectsButRecords);
    assert!(failed_ids(&r).contains(&"AUDB-67/stop-then-issue"));
}

/// 新しい表の試験は新しいケースだけが不合格になり、既存の表は影響を受けない。
#[test]
fn existing_issuance_cases_are_untouched() {
    assert_eq!(contract::issuance::cases::<Fake>().len(), 6);
}

/// 4 通り (a)〜(d) のケース ID（AUDB-67。`RVPG-25` の本人単位の宛先の前提）。
const RECORD_SUITE: [(&str, &str); 6] = [
    ("a", "AUDB-67/hundred-issues-one-record"),
    ("b", "AUDB-67/issued-implies-recorded"),
    ("c", "AUDB-67/stop-race"),
    ("c", "AUDB-67/issue-then-stop"),
    ("c", "AUDB-67/stop-then-issue"),
    ("d", "AUDB-67/read-own-records"),
];

/// 一式を流し、4 通りの全 ID が実行された上で、不合格だった ID を返す。
fn run_suite(variant: Variant) -> Vec<&'static str> {
    let base = block_on(run_cases(
        "fake",
        || Fake::new(variant),
        &contract::issuance::cases(),
    ));
    let race = run(variant);
    let mut failed = failed_ids(&base);
    failed.extend(failed_ids(&race));
    for (kind, id) in RECORD_SUITE {
        let n = [&base, &race]
            .iter()
            .flat_map(|r| r.outcomes.iter())
            .filter(|o| o.id == id)
            .count();
        // 0 件を合格と読まない（AUDB-6）。
        assert_eq!(n, 1, "kind {kind}: case not executed exactly once");
    }
    failed.retain(|id| RECORD_SUITE.iter().any(|(_, s)| s == id));
    failed
}

#[test]
fn record_suite_runs_all_four_kinds_and_passes() {
    assert_eq!(run_suite(Variant::Correct), Vec::<&str>::new());
    let kinds: HashSet<_> = RECORD_SUITE.iter().map(|(k, _)| *k).collect();
    assert_eq!(kinds.len(), 4);
}

#[test]
fn record_suite_detects_stop_erasing_records() {
    let failed = run_suite(Variant::StopErasesRecords);
    for id in [
        "AUDB-67/stop-race",
        "AUDB-67/issue-then-stop",
        "AUDB-67/stop-then-issue",
    ] {
        assert!(failed.contains(&id));
    }
}

#[test]
fn record_suite_detects_issue_without_record_after_stop() {
    assert!(run_suite(Variant::DropsAfterStop).contains(&"AUDB-67/stop-then-issue"));
}
