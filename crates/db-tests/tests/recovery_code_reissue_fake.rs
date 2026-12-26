//! AUDB-49 の再発行・失効のケースを、試験専用の偽の実装で確かめる（TASK-610 6/8）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `AUDB-49` の確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use fandhe_auth_secret::SecretString;
use std::future::Future;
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

/// 1 回だけ `Pending` を返し、同時の呼び出しに割り込ませる。
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 再発行で旧いコードを失効させない。
    NoRevoke,
    /// 再発行が本人を問わず失効させる。
    RevokeEveryone,
    /// 再発行が消費済みを未使用に戻す。
    ReviveConsumed,
    /// 衝突を見つける前に旧いコードを失効させ、戻さない。
    PartialOnCollision,
    /// 失効と保存の間で順を譲り、同じ本人の再発行を直列にしない。
    UnserializedReissue,
    /// 衝突を別の拒否で返す。
    WrongRejection,
    /// 再発行が成否不明を返す。
    ReissueUnknown,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Unused,
    Consumed,
    Revoked,
}

struct Row {
    principal: Vec<u8>,
    id: Vec<u8>,
    secret: SecretString,
    state: State,
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            rows: Mutex::default(),
        }
    }

    fn revoke(&self, principal: Option<&[u8]>) {
        let mut rows = self.rows.lock().unwrap();
        for r in rows.iter_mut() {
            let mine = principal.is_none_or(|p| p == r.principal.as_slice());
            if mine && r.state == State::Unused {
                r.state = State::Revoked;
            }
        }
    }
}

impl RecoveryCodeStore for Fake {
    async fn consume_recovery_code(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        yield_once().await;
        let mut rows = self.rows.lock().unwrap();
        let hit = rows.iter_mut().find(|r| {
            r.id == code.id().as_bytes()
                && r.principal == code.principal().as_bytes()
                && r.secret.expose() == code.secret().expose()
                && r.state == State::Unused
        });
        match hit {
            Some(r) => {
                r.state = State::Consumed;
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        }
    }

    async fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> Result<Option<PrincipalId>, StoreError> {
        yield_once().await;
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .iter()
            .find(|r| {
                r.id == id.as_bytes()
                    && r.secret.expose() == secret.expose()
                    && r.state == State::Unused
            })
            .and_then(|r| PrincipalId::new(r.principal.clone())))
    }

    async fn revoke_unused_recovery_codes(
        &self,
        revocation: Recorded<RecoveryCodeRevocation>,
    ) -> Result<(), StoreError> {
        yield_once().await;
        let (r, _records) = revocation.into_parts();
        self.revoke(Some(r.principal().as_bytes()));
        Ok(())
    }

    async fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        yield_once().await;
        if self.mode == Mode::ReissueUnknown {
            return Err(StoreError::Unknown);
        }
        let (r, _records) = reissue.into_parts();
        let who = r.principal().as_bytes().to_vec();
        let clash = |this: &Self| {
            let rows = this.rows.lock().unwrap();
            r.codes()
                .iter()
                .any(|c| rows.iter().any(|row| row.id == c.id().as_bytes()))
        };
        let reject = if self.mode == Mode::WrongRejection {
            Rejection::AlreadyConsumed
        } else {
            Rejection::AlreadyRegistered
        };
        if self.mode == Mode::PartialOnCollision {
            self.revoke(Some(&who));
        }
        if clash(self) {
            return Err(StoreError::Rejected(reject));
        }
        match self.mode {
            Mode::NoRevoke => {}
            Mode::RevokeEveryone => self.revoke(None),
            Mode::PartialOnCollision => {}
            _ => self.revoke(Some(&who)),
        }
        if self.mode == Mode::ReviveConsumed {
            for row in self.rows.lock().unwrap().iter_mut() {
                if row.principal == who && row.state == State::Consumed {
                    row.state = State::Unused;
                }
            }
        }
        if self.mode == Mode::UnserializedReissue {
            yield_once().await;
        }
        let mut rows = self.rows.lock().unwrap();
        for c in r.codes() {
            rows.push(Row {
                principal: who.clone(),
                id: c.id().as_bytes().to_vec(),
                secret: SecretString::new(c.secret().expose().to_owned()),
                state: State::Unused,
            });
        }
        Ok(())
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::recovery_code::reissue_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(r: &TableRun) -> Vec<usize> {
    assert_eq!(r.executed(), 4, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.failure().is_some())
        .map(|(i, _)| i)
        .collect()
}

#[test]
fn correct_store_passes_all_cases() {
    assert_eq!(failed_at(&run(Mode::Correct)), Vec::<usize>::new());
}

#[test]
fn no_revoke_is_detected() {
    assert_eq!(failed_at(&run(Mode::NoRevoke)), vec![0, 3]);
}

#[test]
fn revoking_other_principals_is_detected() {
    // 別の本人の組を失効させるので、別の本人を準備する 3 ケースが不合格になる。
    assert_eq!(failed_at(&run(Mode::RevokeEveryone)), vec![0, 1, 2]);
}

#[test]
fn reviving_consumed_codes_is_detected() {
    assert!(failed_at(&run(Mode::ReviveConsumed)).contains(&0));
}

#[test]
fn partial_change_on_collision_is_detected() {
    assert_eq!(failed_at(&run(Mode::PartialOnCollision)), vec![1]);
}

#[test]
fn unserialized_reissue_is_detected_by_the_concurrent_case() {
    assert_eq!(failed_at(&run(Mode::UnserializedReissue)), vec![3]);
}

#[test]
fn wrong_rejection_is_detected() {
    assert_eq!(failed_at(&run(Mode::WrongRejection)), vec![1]);
}

#[test]
fn unknown_reissue_fails_every_case() {
    assert_eq!(failed_at(&run(Mode::ReissueUnknown)), vec![0, 1, 2, 3]);
}
