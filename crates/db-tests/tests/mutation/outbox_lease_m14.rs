//! 変異 M14-1・M14-2: outbox の貸出の壊れ方（TASK-599 6/8。ADB-14・AUDB-22）。本物の契約ケース表を流して検知を確かめる。
//!
//! - M14-1: 取り出しから行ロックと貸出を外し、未完了の先頭を読むだけにする。
//! - M14-2: 貸出の期限が切れた行を再び取り出さない。
//!
//! M14-2 は強制終了なしの `ADB-14` では合格する。止まった貸出の回収を見る `ADB-14/abandoned-lease` が捕まえる。
//! PG の表に当てる検知の全数は TASK-627。模擬での検知は確定の範囲の拡大にも組込み先の合格にも数えない（ACPT-7）。
//! 不合格の理由には件数だけを入れ、ID・`jti` を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::yield_once;
use fandhe_auth_core::db_contract::{
    LeasedOutboxNotice, OutboxEntryId, OutboxJti, OutboxSenderId, RevocationStore, StoreError,
    outbox_lease_expires_at_ms,
};
use fandhe_auth_db_tests::contract::revocation::{OutboxNoticeSeed, outbox_lease_cases};
use fandhe_auth_db_tests::runner::run_cases;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::{Mutex, OnceLock};

struct Row {
    id: OutboxEntryId,
    jti: OutboxJti,
    lease_expires_at_ms: Option<i64>,
}

/// 未完了の行だけを順番つきで持つ（完了で取り除く）。貸せる先頭は短い走査で見つかる。
/// 完了は ID の索引で引く。M14-1 は完了済みの ID への完了が大量に出るので、全行の走査だと重い（#8260）。
/// 行の ID は投入ごとに違う。
#[derive(Default)]
struct Pending {
    next: u64,
    rows: BTreeMap<u64, Row>,
    by_id: HashMap<OutboxEntryId, u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    DropsLease,
    SkipsExpiredReclaim,
}

/// 対照と変異の差は `mode` だけ。往復 1 回ごとに順を譲り、往復の中は原子的に適用する。
struct Outbox {
    pending: Mutex<Pending>,
    mode: Mode,
}

impl OutboxNoticeSeed for Outbox {
    fn seed_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        jti: &OutboxJti,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut p = self.pending.lock().unwrap();
        let n = p.next;
        p.next += 1;
        let earlier = p.by_id.insert(entry_id.clone(), n);
        assert!(earlier.is_none(), "an outbox entry ID was seeded twice");
        p.rows.insert(
            n,
            Row {
                id: entry_id.clone(),
                jti: jti.clone(),
                lease_expires_at_ms: None,
            },
        );
        std::future::ready(Ok(()))
    }
}

impl RevocationStore for Outbox {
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
        let mode = self.mode;
        async move {
            yield_once().await;
            let mut p = self.pending.lock().unwrap();
            let Some(exp) = outbox_lease_expires_at_ms(now_ms, lease_ms) else {
                return Ok(None);
            };
            let row = p.rows.values_mut().find(|r| match mode {
                Mode::DropsLease => true,
                Mode::Control => r.lease_expires_at_ms.is_none_or(|e| e <= now_ms),
                Mode::SkipsExpiredReclaim => r.lease_expires_at_ms.is_none(),
            });
            Ok(row.map(|r| {
                if mode != Mode::DropsLease {
                    r.lease_expires_at_ms = Some(exp);
                }
                LeasedOutboxNotice::new(r.id.clone(), r.jti.clone(), exp)
            }))
        }
    }

    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let id = entry_id.clone();
        async move {
            yield_once().await;
            let mut p = self.pending.lock().unwrap();
            let key = p.by_id.remove(&id);
            Ok(key.is_some_and(|k| p.rows.remove(&k).is_some()))
        }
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

const M14_1: Mutant = Mutant {
    id: "M14-1",
    shape: Shape::DropsLease,
    targets: &["ADB-14"],
};

const M14_2: Mutant = Mutant {
    id: "M14-2",
    shape: Shape::SkipsExpiredReclaim,
    targets: &["ADB-14/abandoned-lease"],
};

fn outbox(mode: Mode) -> Outbox {
    Outbox {
        pending: Mutex::new(Pending::default()),
        mode,
    }
}

fn control() -> Outbox {
    outbox(Mode::Control)
}

fn m14_1() -> Outbox {
    outbox(Mode::DropsLease)
}

fn m14_2() -> Outbox {
    outbox(Mode::SkipsExpiredReclaim)
}

fn detect(m: &Mutant, make: fn() -> Outbox) -> Detection {
    block_on(run_mutant(
        ("control", control, &outbox_lease_cases()),
        (m, make, &outbox_lease_cases()),
    ))
}

/// M14-1 は同じ通知を送り直すので、1 回の実行が重い。同じ判定を見る 2 つの試験で実行を分け合う。
fn detect_m14_1() -> Detection {
    static RUN: OnceLock<Detection> = OnceLock::new();
    RUN.get_or_init(|| detect(&M14_1, m14_1)).clone()
}

#[test]
fn control_passes_outbox_lease_table() {
    let r = block_on(run_cases("control", control, &outbox_lease_cases()));
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn m14_1_is_detected() {
    let d = detect_m14_1();
    assert!(
        matches!(&d, Detection::Detected { failed } if failed.contains(&"ADB-14")),
        "{d:?}"
    );
}

#[test]
fn m14_2_is_detected_only_by_the_abandoned_lease_case() {
    assert_eq!(
        detect(&M14_2, m14_2),
        Detection::Detected {
            failed: vec!["ADB-14/abandoned-lease"]
        }
    );
}

#[test]
fn control_as_mutant_is_undetected() {
    for m in [&M14_1, &M14_2] {
        assert_eq!(detect(m, control), Detection::Undetected { failed: vec![] });
    }
}

#[test]
fn summary_records_m14() {
    let mut summary = MutationSummary::default();
    summary.push(&M14_1, detect_m14_1());
    summary.push(&M14_2, detect(&M14_2, m14_2));
    assert_eq!(summary.executed(), 2);
    assert_eq!(summary.undetected(), 0);
}
