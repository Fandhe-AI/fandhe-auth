//! ADB-6（AUDB-14）の失敗の注入と同時消費のケースを、試験専用の偽の実装で確かめる（TASK-592 3/4）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。正式な変異 M6-1 は `tests/mutation/invitation_m6_1.rs`（4/4）が持つ。

use fandhe_auth_core::db_contract::{
    InvitationRedemption, InvitationStore, PresentedInvitation, PrincipalId, Recorded, Rejection,
    StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    invitation::{
        InvitationInterruptedRedeem, InvitationReadBack, InvitationSeed, RedeemInjection,
        RedemptionEffects,
    },
};
use fandhe_auth_db_tests::runner::{Report, run_cases};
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

fn run(make: impl Fn() -> Fake) -> Report {
    block_on(run_cases("fake", make, &contract::invitation::cases()))
}

/// 壊し方。
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 文ごとに即時に反映し、注入で巻き戻さない。
    NoRollback,
    /// 注入を無視して commit し、成功を返す。
    InjectionIgnored,
    /// 注入で拒否を返す。
    InjectionRejected,
    /// 読み返しが常に 0。
    ReadBackZero,
    /// 未消費を読み、割り込みの後に無条件で消費する。
    CheckThenAct,
    /// 敗者が再試行可能の誤り。
    LoserRetryable,
    /// 敗者が成否不明。
    LoserUnknown,
    /// 準備が成否不明。
    SeedUnknown,
}

struct Row {
    secret: SecretString,
    consumed: bool,
}

#[derive(Default)]
struct State {
    invitations: Vec<Row>,
    principals: Vec<Vec<u8>>,
    credentials: Vec<Vec<u8>>,
    records: Vec<Vec<u8>>,
}

struct Fake {
    mode: Mode,
    state: Mutex<State>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }

    fn find(s: &State, inv: &PresentedInvitation) -> Option<usize> {
        s.invitations
            .iter()
            .position(|r| r.secret.expose() == inv.secret().expose())
    }

    /// 全部を作業の入れ物に溜め、最後に 1 回のロックで反映する（正しい実装）。
    fn apply(
        &self,
        r: Recorded<InvitationRedemption>,
        stop: Option<RedeemInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = r.into_parts();
        let principal = change.principal().as_bytes().to_vec();
        let cred = change
            .first_credential()
            .credential_id()
            .as_bytes()
            .to_vec();
        let mut s = self.state.lock().expect("lock");
        let i = Self::find(&s, change.invitation())
            .filter(|i| !s.invitations[*i].consumed)
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        let eager = self.mode == Mode::NoRollback;
        for step in [
            RedeemInjection::AfterConsume,
            RedeemInjection::AfterPrincipal,
            RedeemInjection::BeforeCommit,
        ] {
            match step {
                RedeemInjection::AfterConsume => {
                    if eager {
                        s.invitations[i].consumed = true;
                    }
                }
                RedeemInjection::AfterPrincipal => {
                    if eager {
                        s.principals.push(principal.clone());
                    }
                }
                RedeemInjection::BeforeCommit => {
                    if eager {
                        s.credentials.push(cred.clone());
                        for _ in 0..records.len() {
                            s.records.push(principal.clone());
                        }
                    }
                }
            }
            if stop == Some(step) {
                return match self.mode {
                    Mode::InjectionIgnored => {
                        if !eager {
                            Self::commit(&mut s, i, &principal, &cred, records.len());
                        }
                        Ok(())
                    }
                    Mode::InjectionRejected => {
                        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                    }
                    _ => Err(StoreError::Unknown),
                };
            }
        }
        if !eager {
            Self::commit(&mut s, i, &principal, &cred, records.len());
        }
        Ok(())
    }

    fn commit(s: &mut State, i: usize, principal: &[u8], cred: &[u8], records: usize) {
        s.invitations[i].consumed = true;
        s.principals.push(principal.to_vec());
        s.credentials.push(cred.to_vec());
        for _ in 0..records {
            s.records.push(principal.to_vec());
        }
    }
}

impl InvitationSeed for Fake {
    fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        _expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let r = if self.mode == Mode::SeedUnknown {
            Err(StoreError::Unknown)
        } else {
            self.state.lock().expect("lock").invitations.push(Row {
                secret: SecretString::new(invitation.secret().expose().to_owned()),
                consumed: false,
            });
            Ok(())
        };
        std::future::ready(r)
    }
}

impl InvitationStore for Fake {
    fn record_registration_attempt(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RegistrationAttempt,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        // TODO(TASK-610): 実装は #839。成功と読まれる値は返さない。
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn match_registration_attempt(
        &self,
        _: &fandhe_auth_core::db_contract::RegistrationReplay,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::PrincipalId>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn redeem_reinvitation(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::ReinvitationRedemption,
        >,
        _: i64,
    ) -> impl std::future::Future<
        Output = Result<fandhe_auth_core::db_contract::PrincipalId, StoreError>,
    > + Send {
        // TODO(TASK-610): 実装は #839。成功・本人 ID と読まれる値は返さない。
        std::future::ready(Err(StoreError::Unknown))
    }
    async fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        _now_ms: i64,
    ) -> Result<(), StoreError> {
        {
            if self.mode == Mode::CheckThenAct {
                let (change, records) = redemption.into_parts();
                let principal = change.principal().as_bytes().to_vec();
                let cred = change
                    .first_credential()
                    .credential_id()
                    .as_bytes()
                    .to_vec();
                let i = {
                    let s = self.state.lock().expect("lock");
                    Self::find(&s, change.invitation()).filter(|i| !s.invitations[*i].consumed)
                };
                yield_once().await;
                let Some(i) = i else {
                    return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
                };
                let mut s = self.state.lock().expect("lock");
                Self::commit(&mut s, i, &principal, &cred, records.len());
                return Ok(());
            }
            match self.apply(redemption, None) {
                Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => match self.mode {
                    Mode::LoserRetryable => Err(StoreError::Retryable),
                    Mode::LoserUnknown => Err(StoreError::Unknown),
                    _ => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                },
                other => other,
            }
        }
    }
}

impl InvitationInterruptedRedeem for Fake {
    fn redeem_invitation_interrupted(
        &self,
        redemption: Recorded<InvitationRedemption>,
        _now_ms: i64,
        at: RedeemInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.apply(redemption, Some(at)))
    }
}

impl InvitationReadBack for Fake {
    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send {
        let r = if self.mode == Mode::ReadBackZero {
            RedemptionEffects {
                principals: 0,
                credentials: 0,
                records: 0,
            }
        } else {
            let s = self.state.lock().expect("lock");
            let hit = |p: &Vec<u8>| principals.iter().any(|x| x.as_bytes() == p.as_slice());
            RedemptionEffects {
                principals: s.principals.iter().filter(|p| hit(p)).count(),
                credentials: s
                    .credentials
                    .iter()
                    .filter(|c| {
                        // credential は本人の ID の印（種別の位置）だけ違うので、本人側へ写して照合する。
                        let mut p = (*c).clone();
                        p[2] = 1;
                        hit(&p)
                    })
                    .count(),
                records: s.records.iter().filter(|p| hit(p)).count(),
            }
        };
        std::future::ready(Ok(r))
    }
}

fn failed(r: &Report) -> Vec<usize> {
    (0..r.executed())
        .filter(|i| r.outcomes[*i].failure.is_some())
        .collect()
}

#[test]
fn correct_store_passes() {
    let r = run(|| Fake::new(Mode::Correct));
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn injection_defects_fail_only_the_injection_case() {
    for mode in [
        Mode::NoRollback,
        Mode::InjectionIgnored,
        Mode::InjectionRejected,
    ] {
        let r = run(|| Fake::new(mode));
        assert_eq!(failed(&r), vec![0]);
    }
}

#[test]
fn check_then_act_fails_only_the_concurrent_case() {
    let r = run(|| Fake::new(Mode::CheckThenAct));
    assert_eq!(failed(&r), vec![1]);
}

#[test]
fn losers_with_other_errors_fail_both_cases() {
    // 再提示の拒否も同じ誤りになるので、注入のケースの再提示の確かめにも掛かる。
    for mode in [Mode::LoserRetryable, Mode::LoserUnknown] {
        let r = run(|| Fake::new(mode));
        assert_eq!(failed(&r), vec![0, 1]);
    }
}

#[test]
fn read_back_zero_fails_every_case() {
    let r = run(|| Fake::new(Mode::ReadBackZero));
    assert_eq!(failed(&r), vec![0, 1]);
}

#[test]
fn unknown_seed_is_a_failure() {
    let r = run(|| Fake::new(Mode::SeedUnknown));
    assert_eq!((r.executed(), r.failed()), (2, 2));
}

#[test]
fn failure_reasons_do_not_contain_secret_parts() {
    for mode in [Mode::NoRollback, Mode::CheckThenAct, Mode::SeedUnknown] {
        let r = run(|| Fake::new(mode));
        for o in &r.outcomes {
            let msg = o.failure.as_deref().unwrap_or("");
            let longest = msg
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 32);
        }
    }
}
