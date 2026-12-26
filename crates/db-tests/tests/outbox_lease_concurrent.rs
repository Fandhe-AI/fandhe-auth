//! ADB-14（AUDB-22）の多送信者の送出ケースを、試験専用の偽の実装で確かめる（TASK-599 4/8）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。〔モック〕の合格で、SIGKILL ではない。
//! 強制終了ありの集計（`tally_outbox_sends_after_kill`）が空振りしないことも、止まった送信者の再現で確かめる。
//! 正式な変異（M14-1・M14-2）の検知は `tests/mutation/outbox_lease_m14.rs`、SIGKILL の本番の流れは adapter-pg の試験（#788）。

use fandhe_auth_core::db_contract::{
    LeasedOutboxNotice, OutboxEntryId, OutboxJti, OutboxSenderId, RevocationStore, StoreError,
    outbox_lease_expires_at_ms,
};
use fandhe_auth_db_tests::contract::revocation::{
    OutboxNoticeSeed, OutboxSendStep, OutboxSenderOutcome, outbox_lease_cases, run_outbox_sender,
    seed_outbox_notices, send_with_senders, tally_outbox_sends_after_kill,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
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

fn run<S: RevocationStore + OutboxNoticeSeed>(make: impl Fn() -> S) -> TableRun {
    block_on(run_cases("fake", make, &outbox_lease_cases()))
}

struct Slot {
    id: OutboxEntryId,
    jti: OutboxJti,
    lease_expires_at_ms: Option<i64>,
    done: bool,
}

/// 完了の挙動だけを切り替えられる偽の実装。貸出は 1 回のロックの中で判定と付与を行う。
struct Fake {
    slots: Mutex<Vec<Slot>>,
    complete_marks_done: bool,
    lease_always_first: bool,
    reclaim_expired: bool,
}

impl Fake {
    fn correct() -> Self {
        Self {
            slots: Mutex::new(Vec::new()),
            complete_marks_done: true,
            lease_always_first: false,
            reclaim_expired: true,
        }
    }
    /// 期限切れの貸出を取り直さない（M14-2 に当たる形。正式な検知は #789）。
    fn no_reclaim() -> Self {
        Self {
            reclaim_expired: false,
            ..Self::correct()
        }
    }
    /// 完了が何もしない。期限切れの後も未完了のまま残る。
    fn noop_complete() -> Self {
        Self {
            complete_marks_done: false,
            ..Self::correct()
        }
    }
    /// 貸出が常に先頭を返し、完了済みでも貸し続ける。
    fn no_claim() -> Self {
        Self {
            lease_always_first: true,
            ..Self::correct()
        }
    }
}

impl OutboxNoticeSeed for Fake {
    fn seed_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        jti: &OutboxJti,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.slots.lock().expect("lock").push(Slot {
            id: entry_id.clone(),
            jti: jti.clone(),
            lease_expires_at_ms: None,
            done: false,
        });
        std::future::ready(Ok(()))
    }
}

impl RevocationStore for Fake {
    fn revoke_principal_sessions_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalSessionsRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn lease_outbox_notice(
        &self,
        _sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        let mut slots = self.slots.lock().expect("lock");
        let exp = outbox_lease_expires_at_ms(now_ms, lease_ms);
        let found = slots.iter_mut().find(|s| {
            self.lease_always_first
                || (!s.done
                    && match s.lease_expires_at_ms {
                        None => true,
                        Some(e) => self.reclaim_expired && e <= now_ms,
                    })
        });
        let out = match (found, exp) {
            (Some(s), Some(exp)) => {
                s.lease_expires_at_ms = Some(exp);
                Some(LeasedOutboxNotice::new(s.id.clone(), s.jti.clone(), exp))
            }
            _ => None,
        };
        std::future::ready(Ok(out))
    }

    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let mut slots = self.slots.lock().expect("lock");
        let hit = slots.iter_mut().find(|s| &s.id == entry_id && !s.done);
        let r = match hit {
            Some(s) => {
                s.done = self.complete_marks_done;
                true
            }
            None => false,
        };
        std::future::ready(Ok(r))
    }
    fn revoke_session_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn revoke_principal_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn revoke_credential_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::CredentialRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn revoke_agent_registration_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::AgentRegistrationRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
}

/// 成否不明を返す。
struct Unknown;
impl OutboxNoticeSeed for Unknown {
    fn seed_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: &OutboxJti,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}
impl RevocationStore for Unknown {
    fn revoke_principal_sessions_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalSessionsRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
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
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn revoke_principal_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::PrincipalRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn revoke_credential_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::CredentialRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn revoke_agent_registration_with_notice(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::AgentRegistrationRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
}

#[test]
fn correct_store_passes() {
    let r = run(Fake::correct);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn tally_of_a_correct_store_has_no_loss_and_no_duplicate() {
    let store = Fake::correct();
    let lease = NonZeroU32::new(600_000).expect("nonzero");
    let tally = block_on(async {
        let seeded = seed_outbox_notices(&store, 0xB2, 500).await.expect("seed");
        send_with_senders(&[&store, &store], 8, 1_000, lease, &seeded).await
    });
    assert!(tally.is_clean(), "{tally:?}");
    assert_eq!(
        (tally.seeded(), tally.sent(), tally.distinct_jti()),
        (500, 500, 500)
    );
    assert_eq!(
        (tally.duplicate_sends(), tally.missing(), tally.leftover()),
        (0, 0, 0)
    );
}

#[test]
fn complete_that_does_nothing_is_detected() {
    // 完了されない件は期限切れの後も貸せる（leftover）。
    let r = run(Fake::noop_complete);
    assert_eq!((r.executed(), r.failed()), (2, 2));
}

#[test]
fn lease_that_repeats_one_notice_is_detected_and_terminates() {
    // 同じ件を返し続ける実装は、重複と上限超過で不合格になり、ループは止まる。
    let r = run(Fake::no_claim);
    assert_eq!((r.executed(), r.failed()), (2, 2));
}

#[test]
fn store_that_never_reclaims_fails_only_the_abandoned_lease_case() {
    // 強制終了なしの ADB-14 では合格し、止まった貸出の回収のケースだけが不合格になる。
    let r = run(Fake::no_reclaim);
    assert_eq!((r.executed(), r.failed()), (2, 1));
}

#[test]
fn unknown_is_a_failure() {
    // 準備の成否不明（Unknown）を成功に数えない（AUDB-28）。
    let r = run(|| Unknown);
    assert_eq!((r.executed(), r.failed()), (2, 2));
}

const LEASE: u32 = 600_000;

/// 3 件目で完了せずに止まる送信者を 2 本動かし（貸出を持つ未完了の行を作る）、
/// 期限が切れた後に生き残り側が送り直す流れを集計する。
fn kill_flow(store: &Fake) -> fandhe_auth_db_tests::contract::revocation::OutboxKillTally {
    let lease = NonZeroU32::new(LEASE).expect("nonzero");
    block_on(async {
        let seeded = seed_outbox_notices(store, 0xB3, 200).await.expect("seed");
        let mut victim_sent = Vec::new();
        let mut held = Vec::new();
        for s in 0..2u8 {
            let id = OutboxSenderId::new(vec![1, s]).expect("id");
            let mut sent_here = 0;
            let mut last = None;
            let out = run_outbox_sender(store, &id, &|| 1_000, lease, 200, &mut |j: &OutboxJti| {
                sent_here += 1;
                victim_sent.push(j.clone());
                if sent_here >= 3 {
                    last = Some(j.clone());
                    OutboxSendStep::Abandon
                } else {
                    OutboxSendStep::Complete
                }
            })
            .await;
            assert_eq!(out.abandoned(), 1);
            held.extend(last);
        }
        let mut survivor_sent = Vec::new();
        let mut total = OutboxSenderOutcome::default();
        for s in 0..4u8 {
            let id = OutboxSenderId::new(vec![2, s]).expect("id");
            let out = run_outbox_sender(
                store,
                &id,
                &|| 1_000 + i64::from(LEASE),
                lease,
                200,
                &mut |j: &OutboxJti| {
                    survivor_sent.push(j.clone());
                    OutboxSendStep::Complete
                },
            )
            .await;
            total.merge(&out);
        }
        let probe = OutboxSenderId::new(vec![3]).expect("id");
        let leftover = usize::from(
            store
                .lease_outbox_notice(&probe, 1_000 + 2 * i64::from(LEASE) + 1, lease)
                .await
                .expect("lease")
                .is_some(),
        );
        tally_outbox_sends_after_kill(
            &seeded,
            &victim_sent,
            &survivor_sent,
            &held,
            &total,
            leftover,
            0,
        )
    })
}

#[test]
fn kill_tally_of_a_correct_store_recovers_held_notices() {
    let t = kill_flow(&Fake::correct());
    assert!(t.is_clean_after_kill(), "{t:?}");
    assert_eq!((t.held_at_kill(), t.held_recovered()), (2, 2));
    // 止まった送信者が送った件が再送されるので、重複は出るが合否に入れない。
    assert_eq!(t.duplicate_sends(), 2);
    assert!(!t.is_clean_without_kill());
}

#[test]
fn kill_tally_duplicates_do_not_hide_a_missing_notice() {
    // 試験の数は要件の値ではない（AUDB-23）。重複は記録だけで、取りこぼしの判定は緩めない。
    let j: Vec<OutboxJti> = (0..3u8)
        .map(|n| OutboxJti::new(vec![0xC1, n]).expect("jti"))
        .collect();
    let survivor = [j[0].clone(), j[0].clone(), j[0].clone(), j[1].clone()];
    let t = tally_outbox_sends_after_kill(
        &j,
        &[],
        &survivor,
        &[j[1].clone()],
        &OutboxSenderOutcome::default(),
        0,
        0,
    );
    assert_eq!(t.duplicate_sends(), 2);
    assert_eq!(t.missing(), 1);
    assert!(!t.is_clean_after_kill(), "{t:?}");
    assert!(!t.is_clean_without_kill(), "{t:?}");
    let shown = format!("{t:?}");
    assert!(shown.contains("duplicates=2"), "{shown}");
    assert!(!shown.contains("c1"), "{shown}");
}

#[test]
fn kill_tally_detects_a_store_that_never_reclaims_expired_leases() {
    // 止めた側の記録に行が残るので missing は 0 でも、貸出を持っていた件の回収で不合格になる。
    let t = kill_flow(&Fake::no_reclaim());
    assert!(!t.is_clean_after_kill(), "{t:?}");
    assert_eq!((t.held_at_kill(), t.held_recovered()), (2, 0));
}

#[test]
fn kill_tally_without_held_notices_is_not_clean() {
    // 止める前の状態が作れなかった実行を合格と読まない。
    let seeded = block_on(async {
        seed_outbox_notices(&Fake::correct(), 0xB4, 3)
            .await
            .expect("seed")
    });
    let t = tally_outbox_sends_after_kill(
        &seeded,
        &[],
        &seeded,
        &[],
        &OutboxSenderOutcome::default(),
        0,
        0,
    );
    assert_eq!(t.held_at_kill(), 0);
    assert!(!t.is_clean_after_kill(), "{t:?}");
}
