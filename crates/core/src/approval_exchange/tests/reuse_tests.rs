//! 承認の再利用の負の試験（`TASK-789` 2/6。`HAPR-19`・`DGRT-9`・`DGRT-34`・`DGRT-36`・`ADLG-3`・`HAPR-3`・`HAPR-9`）。
//!
//! 確認は `judge_confirmation` に通し、承認と交換は `MemStore` へ渡す。各 100 件で成功の数を数え、並列は 8 本で交換する。
//!
//! 限界:
//! - store は〔モック〕。並行時の原子性は store の実装の義務で、契約テスト（`ADB-5`）が持つ。
//! - `HAPR-19` を満たした根拠や確定にならず（`ACPT-7`）、人のレビュー（`TASK-83`）の代わりにもならない。
//! - 別のクライアント・鍵の照合は範囲外（`TASK-416`）。HTTP の形は組込み先の担当。
//! - 交換は必ず `exchange_approval_once` 経由で呼ぶ（`tests/approval_exchange_single_site.rs` の走査に合わせる）。

use super::*;
use crate::approval_confirmation::{
    ConfirmationAction, ConfirmationInput, ConfirmationMethod, ConfirmationOutcome,
    ConfirmationRefusal, judge_confirmation,
};
use std::sync::Barrier;

const N: usize = 100;
const PARALLEL: usize = 8;
const NOT_EXCHANGEABLE: Result<(), E> = Err(E::Refused(R::NotExchangeable));

fn confirmed() -> ConfirmationInput {
    ConfirmationInput {
        action: ConfirmationAction::Approve,
        method: ConfirmationMethod::OwnScreenOperation,
        human_confirmed: true,
        session_valid: true,
        viewed_by_this_session: true,
        recently_authenticated: true,
        pending: true,
    }
}

/// どこで止まったか。確認の拒否のときは store を呼ばない。
#[derive(Debug, PartialEq, Eq)]
enum Approval {
    ConfirmationRefused(ConfirmationRefusal),
    Store(Result<(), StoreError>),
}

fn approve_with(
    s: &MemStore,
    id: &DeviceRequestId,
    input: ConfirmationInput,
    now: i64,
) -> Approval {
    match judge_confirmation(input) {
        ConfirmationOutcome::Refused(why) => Approval::ConfirmationRefused(why),
        ConfirmationOutcome::ConditionsMet => {
            Approval::Store(block_on(s.approve_device_request(id, now)))
        }
    }
}

fn approved(ids: &[u8], exp: i64) -> MemStore {
    let s = started(ids, exp);
    for b in ids {
        assert_eq!(
            approve_with(&s, &rid(*b), confirmed(), 10),
            Approval::Store(Ok(()))
        );
    }
    s
}

/// 8 本が同時に同じ要求を交換し、(成功, `NotExchangeable`) の数を返す。
fn race<S: DeviceRequestStore + Sync>(s: &S, id: &DeviceRequestId, now: i64) -> (usize, usize) {
    let start = Barrier::new(PARALLEL);
    let results: Vec<_> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..PARALLEL)
            .map(|_| {
                sc.spawn(|| {
                    start.wait();
                    block_on(exchange_approval_once(s, id, now))
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let refused = results.iter().filter(|r| **r == NOT_EXCHANGEABLE).count();
    (ok, refused)
}

/// 状態の読みと書きの間に隙がある壊れた store。数え方が違反を検知できることの陽性対照。
struct RacyStore {
    state: Mutex<S>,
    gap: Barrier,
}

impl DeviceRequestStore for RacyStore {
    fn start_device_request(
        &self,
        _: &NewDeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn insert_unique_user_code(
        &self,
        _: &NewDeviceRequest,
        _: &crate::db_contract::UserCodeHmac,
        _: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        // 試験専用: この表では流さない。成否不明は失敗として扱う
        std::future::ready(Err(StoreError::Unknown))
    }
    fn approve_device_request(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn deny_device_request(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn exchange_device_request(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let seen = *self.state.lock().unwrap();
        // 読んだ後にロックを放して全員をそろえ、その後で書く。
        self.gap.wait();
        let out = if seen == S::Approved {
            *self.state.lock().unwrap() = S::Exchanged;
            Ok(())
        } else {
            Err(REFUSED)
        };
        std::future::ready(out)
    }
    fn device_request_state(
        &self,
        _: &DeviceRequestId,
        _: i64,
    ) -> impl Future<Output = Result<Option<S>, StoreError>> + Send {
        std::future::ready(Ok(Some(*self.state.lock().unwrap())))
    }
}

#[test]
fn hapr19_dgrt9_one_approval_allows_exactly_one_exchange() {
    let (mut first, mut later) = (0, 0);
    for _ in 0..N {
        let s = approved(&[1], 100);
        first += usize::from(block_on(exchange_approval_once(&s, &rid(1), 11)).is_ok());
        for t in [12, 13] {
            later += usize::from(block_on(exchange_approval_once(&s, &rid(1), t)).is_ok());
            assert_eq!(
                block_on(exchange_approval_once(&s, &rid(1), t)),
                NOT_EXCHANGEABLE
            );
        }
        assert_eq!(s.state_of(&rid(1)), Some(S::Exchanged));
    }
    assert_eq!((first, later), (N, 0));
}

#[test]
fn hapr19_dgrt9_parallel_exchanges_of_one_approval_succeed_once() {
    for _ in 0..N {
        let s = approved(&[1], 100);
        assert_eq!(race(&s, &rid(1), 11), (1, PARALLEL - 1));
        assert_eq!(s.state_of(&rid(1)), Some(S::Exchanged));
    }
}

#[test]
fn audb2_counting_detects_a_read_then_write_store() {
    let s = RacyStore {
        state: Mutex::new(S::Approved),
        gap: Barrier::new(PARALLEL),
    };
    let (ok, _) = race(&s, &rid(1), 11);
    assert!(ok >= 2, "数え方が二重の成功を見つけられない: {ok}");
}

#[test]
fn hapr19_adlg3_another_request_or_text_never_exchanges() {
    let text = DeviceRequestId::new(b"approved: yes".to_vec()).unwrap();
    let (mut wrong, mut own) = (0, 0);
    for _ in 0..N {
        let s = started(&[1, 2], 100);
        assert_eq!(
            approve_with(&s, &rid(1), confirmed(), 10),
            Approval::Store(Ok(()))
        );
        for id in [rid(2), text.clone()] {
            wrong += usize::from(block_on(exchange_approval_once(&s, &id, 11)).is_ok());
        }
        own += usize::from(block_on(exchange_approval_once(&s, &rid(1), 12)).is_ok());
        wrong += usize::from(block_on(exchange_approval_once(&s, &rid(2), 13)).is_ok());
        assert_eq!(s.state_of(&rid(2)), Some(S::Pending));
    }
    assert_eq!((wrong, own), (0, N));
}

#[test]
fn dgrt36_denied_request_stays_denied_after_a_confirmed_approval() {
    let mut succeeded = 0;
    for _ in 0..N {
        let s = started(&[1], 100);
        block_on(s.deny_device_request(&rid(1), 10)).unwrap();
        assert_eq!(
            approve_with(&s, &rid(1), confirmed(), 11),
            Approval::Store(Err(REFUSED))
        );
        succeeded += usize::from(block_on(exchange_approval_once(&s, &rid(1), 12)).is_ok());
        assert_eq!(s.state_of(&rid(1)), Some(S::Denied));
    }
    assert_eq!(succeeded, 0);
}

#[test]
fn dgrt34_expired_approval_never_exchanges_nor_reapproves() {
    let (mut late, mut reapproved, mut before) = (0, 0, 0);
    for _ in 0..N {
        let s = approved(&[1, 2, 3], 100);
        assert_eq!(
            block_on(exchange_approval_once(&s, &rid(1), 100)),
            Err(E::Refused(R::Expired))
        );
        assert_eq!(
            block_on(exchange_approval_once(&s, &rid(2), 101)),
            Err(E::Refused(R::Expired))
        );
        late += usize::from(block_on(exchange_approval_once(&s, &rid(1), 100)).is_ok());
        late += usize::from(block_on(exchange_approval_once(&s, &rid(2), 101)).is_ok());
        reapproved +=
            usize::from(approve_with(&s, &rid(1), confirmed(), 102) == Approval::Store(Ok(())));
        before += usize::from(block_on(exchange_approval_once(&s, &rid(3), 99)).is_ok());
    }
    assert_eq!((late, reapproved, before), (0, 0, N));
}

#[test]
fn hapr3_hapr19_stale_confirmation_does_not_reapprove_an_exchanged_request() {
    let (mut approved_again, mut exchanged_again) = (0, 0);
    for _ in 0..N {
        let stale = confirmed();
        let s = approved(&[1], 100);
        assert_eq!(block_on(exchange_approval_once(&s, &rid(1), 11)), Ok(()));
        // 確認の判定は古い入力でも通る。承認の証拠にはならず、store が拒む。
        assert_eq!(
            judge_confirmation(stale),
            ConfirmationOutcome::ConditionsMet
        );
        let again = approve_with(&s, &rid(1), stale, 12);
        assert_eq!(again, Approval::Store(Err(REFUSED)));
        approved_again += usize::from(again == Approval::Store(Ok(())));
        exchanged_again += usize::from(block_on(exchange_approval_once(&s, &rid(1), 13)).is_ok());
        assert_eq!(s.state_of(&rid(1)), Some(S::Exchanged));
    }
    assert_eq!((approved_again, exchanged_again), (0, 0));
}

#[test]
fn hapr3_hapr9_missing_confirmation_condition_blocks_approval_and_exchange() {
    type Break = (fn(&mut ConfirmationInput), ConfirmationRefusal);
    let breaks: [Break; 5] = [
        (
            |i| i.human_confirmed = false,
            ConfirmationRefusal::NotConfirmed,
        ),
        (
            |i| i.session_valid = false,
            ConfirmationRefusal::SessionInvalid,
        ),
        (
            |i| i.viewed_by_this_session = false,
            ConfirmationRefusal::NotViewed,
        ),
        (
            |i| i.recently_authenticated = false,
            ConfirmationRefusal::ReauthRequired,
        ),
        (|i| i.pending = false, ConfirmationRefusal::NotPending),
    ];
    for (apply, why) in breaks {
        let mut succeeded = 0;
        for _ in 0..N {
            let s = started(&[1], 100);
            let mut input = confirmed();
            apply(&mut input);
            assert_eq!(
                approve_with(&s, &rid(1), input, 10),
                Approval::ConfirmationRefused(why)
            );
            succeeded += usize::from(block_on(exchange_approval_once(&s, &rid(1), 11)).is_ok());
            assert_eq!(s.state_of(&rid(1)), Some(S::Pending));
        }
        assert_eq!(succeeded, 0, "{why:?}");
    }
}
