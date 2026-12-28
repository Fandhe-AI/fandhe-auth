//! 変異 M4-1: 照合の後の消費の更新から「未消費」の条件を外した実装（TASK-590 4/4。ADB-4・AUDB-12）。
//!
//! 照合と消費の間に遅延がある経路でだけ、同じコードが何度も成功する。契約の操作は対照と同じ 1 往復の原子的な更新にする。
//! 模擬の保存は往復ごとに順を譲り、`join_all` が決まった順で回す（AUDB-15）。不合格の理由に ID・秘密部を入れない（SECR-23〜27）。

use super::frame::{Detection, Mutant, MutationSummary, Shape, assess};
use super::{block_on, yield_once};
use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    recovery_code::{RecoveryCodeDelayedConsume, RecoveryCodeSeed},
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use fandhe_auth_secret::SecretString;
use std::future::Future;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 秘密部は `SecretString` で持ち、照合の比較の直前だけ `expose` する（SECR-10・SECR-16）。
struct Key {
    principal: Vec<u8>,
    id: Vec<u8>,
    secret: SecretString,
}

impl Key {
    fn matches(&self, o: &Key) -> bool {
        self.principal == o.principal
            && self.id == o.id
            && self.secret.expose() == o.secret.expose()
    }
}

fn key(code: &PresentedRecoveryCode) -> Key {
    Key {
        principal: code.principal().as_bytes().to_vec(),
        id: code.id().as_bytes().to_vec(),
        secret: SecretString::new(code.secret().expose().to_owned()),
    }
}

/// 実行時に生成する秘密部（SECR-26・SECR-27）。暗号用の乱数ではない（試験専用）。
fn runtime_secret() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(salt);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

/// 対照と変異の差は `drop_unconsumed` だけ。往復の中は原子的に適用する。
struct Codes {
    rows: Mutex<Vec<(Key, bool)>>,
    drop_unconsumed: bool,
}

impl Codes {
    fn new(drop_unconsumed: bool) -> Self {
        Self {
            rows: Mutex::default(),
            drop_unconsumed,
        }
    }

    /// 往復 1 回。lock は await の向こうへ持ち越さない。
    async fn round_trip<R>(&self, f: impl FnOnce(&mut Vec<(Key, bool)>) -> R + Send) -> R {
        yield_once().await;
        f(&mut self.rows.lock().unwrap())
    }
}

fn already() -> StoreError {
    StoreError::Rejected(Rejection::AlreadyConsumed)
}

impl RecoveryCodeSeed for Codes {
    fn seed_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let k = key(code);
        async move {
            self.round_trip(move |rows| rows.push((k, false))).await;
            Ok(())
        }
    }
}

impl RecoveryCodeStore for Codes {
    fn find_recovery_code_owner(
        &self,
        _id: &fandhe_auth_core::db_contract::RecoveryCodeId,
        _secret: &fandhe_auth_secret::SecretString,
    ) -> impl std::future::Future<
        Output = Result<Option<fandhe_auth_core::db_contract::PrincipalId>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_unused_recovery_codes(
        &self,
        _revocation: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCodeRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn reissue_recovery_codes(
        &self,
        _reissue: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCodeReissue,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn consume_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let k = key(code);
        async move {
            let done = self
                .round_trip(move |rows| {
                    match rows.iter_mut().find(|(r, used)| r.matches(&k) && !*used) {
                        Some((_, used)) => {
                            *used = true;
                            true
                        }
                        None => false,
                    }
                })
                .await;
            if done { Ok(()) } else { Err(already()) }
        }
    }
}

impl RecoveryCodeDelayedConsume for Codes {
    fn consume_recovery_code_after_delay(
        &self,
        code: &PresentedRecoveryCode,
        delay: Duration,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (k, k2) = (key(code), key(code));
        async move {
            // 1 往復目: 照合（一致と未消費）。
            let matched = self
                .round_trip(move |rows| rows.iter().any(|(r, used)| r.matches(&k) && !*used))
                .await;
            let deadline = Instant::now() + delay;
            std::future::poll_fn(|cx| {
                if Instant::now() >= deadline {
                    std::task::Poll::Ready(())
                } else {
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            })
            .await;
            if !matched {
                return Err(already());
            }
            // 2 往復目: 更新。対照は未消費のときだけ、変異は条件なしで消費済みにする。
            let drop_cond = self.drop_unconsumed;
            let done = self
                .round_trip(
                    move |rows| match rows.iter_mut().find(|(r, _)| r.matches(&k2)) {
                        Some((_, used)) if drop_cond || !*used => {
                            *used = true;
                            true
                        }
                        _ => false,
                    },
                )
                .await;
            if done { Ok(()) } else { Err(already()) }
        }
    }
}

const M4_1: Mutant = Mutant {
    id: "M4-1",
    shape: Shape::DropsUnconsumedCondition,
    targets: &["ADB-4"],
};

/// 対照。未消費の条件つきの更新に当たる。
fn conditional() -> Codes {
    Codes::new(false)
}

/// 変異 M4-1。照合の後の更新から未消費の条件を外す。
fn m4_1() -> Codes {
    Codes::new(true)
}

fn failed_positions(r: &TableRun) -> Vec<usize> {
    (0..r.executed())
        .filter(|i| r.outcomes()[*i].failure().is_some())
        .collect()
}

/// 対照の報告。遅延のケースは約 5.5 秒かかるので、比べる元は 1 回だけ流して 2 つの試験で分け合う。
fn control_run() -> &'static TableRun {
    static RUN: OnceLock<TableRun> = OnceLock::new();
    RUN.get_or_init(|| {
        block_on(run_cases(
            "conditional",
            conditional,
            &contract::recovery_code::cases(),
        ))
    })
}

#[test]
fn m4_1_is_detected_only_by_the_delayed_cases() {
    let r = block_on(run_cases("m4-1", m4_1, &contract::recovery_code::cases()));
    assert_eq!(
        assess(control_run(), &r, M4_1.targets),
        Detection::Detected {
            failed: vec!["ADB-4", "ADB-4"]
        }
    );
    assert_eq!((r.executed(), failed_positions(&r)), (3, vec![1, 2]));
}

#[test]
fn conditional_store_passes_and_is_undetected_as_mutant() {
    let r = control_run();
    assert_eq!((r.executed(), r.failed()), (3, 0));
    // 変異の側には、新しく流した対照を置く（2 回とも通ることも見る）。
    let again = block_on(run_cases(
        "conditional",
        conditional,
        &contract::recovery_code::cases(),
    ));
    assert_eq!(
        assess(r, &again, M4_1.targets),
        Detection::Undetected { failed: vec![] }
    );
}

#[test]
fn m4_1_is_correct_without_delay_and_summary_records_it() {
    // 遅延なしの契約の操作は未消費の条件を持つので、再提示は拒否される（遅延の経路だけが壊れる）。
    let s = m4_1();
    let code = {
        use fandhe_auth_core::db_contract::{PrincipalId, RecoveryCodeId};
        PresentedRecoveryCode::new(
            PrincipalId::new(vec![1; 16]).unwrap(),
            RecoveryCodeId::new(vec![9; 32]).unwrap(),
            fandhe_auth_secret::SecretString::new(runtime_secret()),
        )
        .unwrap()
    };
    assert_eq!(block_on(s.seed_recovery_code(&code)), Ok(()));
    assert_eq!(block_on(s.consume_recovery_code(&code)), Ok(()));
    assert_eq!(block_on(s.consume_recovery_code(&code)), Err(already()));
    let mut summary = MutationSummary::default();
    summary.push(
        &M4_1,
        Detection::Detected {
            failed: vec!["ADB-4"],
        },
    );
    assert_eq!((summary.executed(), summary.undetected()), (1, 0));
}
