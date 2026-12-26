//! 別の本人の提示と秘密部の不一致を拒むケース（LIFE-24・THRT-25。TASK-718）を、試験専用の偽の実装で確かめる。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::recovery_code::RecoveryCodeSeed;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use fandhe_auth_secret::SecretString;
use std::future::{Future, ready};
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

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 識別部だけで通す。
    IdOnly,
    /// 本人だけ見ない。
    IgnoresPrincipal,
    /// 秘密部だけ見ない。
    IgnoresSecret,
    /// 拒否するが消費する。
    RefusesButConsumes,
    /// 不一致の理由を区別する。
    DistinctError,
    /// 所有者の照会が秘密部を見ない。
    OwnerIgnoresSecret,
    /// 消費済みを誤った提示で未使用に戻す。
    RevivesOnWrong,
}

struct Row {
    principal: Vec<u8>,
    id: Vec<u8>,
    secret: SecretString,
    consumed: bool,
}

struct Fake {
    mode: Mode,
    rows: Mutex<Vec<Row>>,
}

impl Fake {
    fn consume(&self, code: &PresentedRecoveryCode) -> Result<(), StoreError> {
        let refused = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        let mut rows = self.rows.lock().unwrap();
        let Some(row) = rows.iter_mut().find(|r| r.id == code.id().as_bytes()) else {
            return refused;
        };
        let principal = matches!(self.mode, Mode::IdOnly | Mode::IgnoresPrincipal)
            || row.principal == code.principal().as_bytes();
        let secret = matches!(self.mode, Mode::IdOnly | Mode::IgnoresSecret)
            || row.secret.expose() == code.secret().expose();
        if principal && secret {
            if row.consumed {
                return refused;
            }
            row.consumed = true;
            return Ok(());
        }
        match self.mode {
            Mode::RefusesButConsumes => row.consumed = true,
            Mode::RevivesOnWrong => row.consumed = false,
            Mode::DistinctError => return Err(StoreError::Rejected(Rejection::Expired)),
            _ => {}
        }
        refused
    }
}

impl RecoveryCodeStore for Fake {
    fn consume_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.consume(code))
    }

    fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        let rows = self.rows.lock().unwrap();
        let owner = rows
            .iter()
            .find(|r| {
                r.id == id.as_bytes()
                    && !r.consumed
                    && (self.mode == Mode::OwnerIgnoresSecret
                        || r.secret.expose() == secret.expose())
            })
            .and_then(|r| PrincipalId::new(r.principal.clone()));
        ready(Ok(owner))
    }

    fn revoke_unused_recovery_codes(
        &self,
        _: Recorded<RecoveryCodeRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn reissue_recovery_codes(
        &self,
        _: Recorded<RecoveryCodeReissue>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

impl RecoveryCodeSeed for Fake {
    fn seed_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.rows.lock().unwrap().push(Row {
            principal: code.principal().as_bytes().to_vec(),
            id: code.id().as_bytes().to_vec(),
            secret: SecretString::new(code.secret().expose().to_owned()),
            consumed: false,
        });
        ready(Ok(()))
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake {
            mode,
            rows: Mutex::default(),
        },
        &contract::recovery_code::rejection_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。理由に値の 16 進が出ないことも確かめる（SECR-23〜27）。
fn failed_at(mode: Mode) -> Vec<usize> {
    let r = run(mode);
    assert_eq!(r.executed(), 2, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter_map(|(i, o)| {
            let reason = o.failure()?;
            let longest = reason
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 32);
            Some(i)
        })
        .collect()
}

#[test]
fn correct_store_passes_all_cases() {
    assert_eq!(failed_at(Mode::Correct), Vec::<usize>::new());
}

#[test]
fn every_broken_store_is_detected() {
    assert_eq!(failed_at(Mode::IdOnly), vec![0, 1]);
    assert_eq!(failed_at(Mode::IgnoresPrincipal), vec![0]);
    assert_eq!(failed_at(Mode::IgnoresSecret), vec![1]);
    assert_eq!(failed_at(Mode::RefusesButConsumes), vec![0, 1]);
    assert_eq!(failed_at(Mode::DistinctError), vec![0, 1]);
    assert_eq!(failed_at(Mode::OwnerIgnoresSecret), vec![1]);
    assert_eq!(failed_at(Mode::RevivesOnWrong), vec![0, 1]);
}
