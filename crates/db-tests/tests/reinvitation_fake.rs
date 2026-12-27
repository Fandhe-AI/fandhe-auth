//! AUDB-49 の再招待のケースを、試験専用の偽の実装で確かめる（TASK-610 7/8）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも `AUDB-49` の確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    Contact, InvitationRedemption, InvitationStore, PresentedInvitation, PresentedReinvitation,
    PrincipalId, Recorded, RegistrationAttempt, RegistrationReplay, ReinvitationRedemption,
    Rejection, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::invitation::{
    InvitationContactSeed, InvitationReadBack, RedemptionEffects, ReinvitationSeed,
};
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
    /// 新しい本人を作り、そこへ credential を付ける。
    CreatesPrincipal,
    /// 消費済みにしない。
    NoConsume,
    /// 本人が無いと本人を作る。
    SkipOwnerCheck,
    /// 期限ちょうどを受ける。
    ExpiryInclusive,
    /// 消費してから衝突を見つけ、戻さない。
    PartialOnDuplicate,
    /// 本人が無いときだけ別の拒否を返す。
    NonUniformRejection,
    /// 照合と消費の間で順を譲る。
    Unserialized,
    /// 成否不明を返す。
    Unknown,
}

struct Reinvitation {
    secret: SecretString,
    principal: Vec<u8>,
    expires_at_ms: i64,
    consumed: bool,
}

struct Invitation {
    secret: SecretString,
    expires_at_ms: i64,
    consumed: bool,
}

#[derive(Default)]
struct Tables {
    invitations: Vec<Invitation>,
    reinvitations: Vec<Reinvitation>,
    principals: Vec<Vec<u8>>,
    credentials: Vec<(Vec<u8>, Vec<u8>)>,
    records: Vec<Vec<u8>>,
}

struct Fake {
    mode: Mode,
    tables: Mutex<Tables>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            tables: Mutex::default(),
        }
    }
}

enum Check {
    Go(usize, Vec<u8>),
    Stop(StoreError),
}

impl Fake {
    /// 照合（再招待の特定・期限・本人の存在）。
    fn check(&self, t: &mut Tables, secret: &SecretString, now_ms: i64) -> Check {
        let consumed_err = || StoreError::Rejected(Rejection::AlreadyConsumed);
        let Some(i) = t
            .reinvitations
            .iter()
            .position(|r| r.secret.expose() == secret.expose())
        else {
            return Check::Stop(consumed_err());
        };
        if t.reinvitations[i].consumed {
            return Check::Stop(consumed_err());
        }
        let owner = t.reinvitations[i].principal.clone();
        if !t.principals.contains(&owner) {
            match self.mode {
                Mode::SkipOwnerCheck => t.principals.push(owner.clone()),
                Mode::NonUniformRejection => {
                    return Check::Stop(StoreError::Rejected(Rejection::Expired));
                }
                _ => return Check::Stop(consumed_err()),
            }
        }
        let expired = if self.mode == Mode::ExpiryInclusive {
            now_ms > t.reinvitations[i].expires_at_ms
        } else {
            now_ms >= t.reinvitations[i].expires_at_ms
        };
        if expired {
            return Check::Stop(StoreError::Rejected(Rejection::Expired));
        }
        Check::Go(i, owner)
    }
}

impl InvitationStore for Fake {
    fn find_invitation(
        &self,
        _: &fandhe_auth_core::db_contract::PresentedInvitation,
    ) -> impl std::future::Future<
        Output = Result<
            fandhe_auth_core::invitation::InviteRecord,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    async fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let (change, _records) = redemption.into_parts();
        let mut t = self.tables.lock().unwrap();
        let hit = t.invitations.iter().position(|i| {
            i.secret.expose() == change.invitation().secret().expose()
                && !i.consumed
                && now_ms < i.expires_at_ms
        });
        let Some(i) = hit else {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        };
        t.invitations[i].consumed = true;
        let p = change.principal().as_bytes().to_vec();
        t.principals.push(p.clone());
        t.credentials.push((
            change
                .first_credential()
                .credential_id()
                .as_bytes()
                .to_vec(),
            p.clone(),
        ));
        t.records.push(p);
        Ok(())
    }

    async fn redeem_reinvitation(
        &self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
    ) -> Result<PrincipalId, StoreError> {
        if self.mode == Mode::Unknown {
            return Err(StoreError::Unknown);
        }
        yield_once().await;
        let (change, _records) = redemption.into_parts();
        let secret = SecretString::new(change.reinvitation().secret().expose().to_owned());
        let credential = change.new_credential().as_bytes().to_vec();
        let (i, owner) = {
            let mut t = self.tables.lock().unwrap();
            match self.check(&mut t, &secret, now_ms) {
                Check::Go(i, owner) => (i, owner),
                Check::Stop(e) => return Err(e),
            }
        };
        if self.mode == Mode::Unserialized {
            yield_once().await;
        }
        let mut t = self.tables.lock().unwrap();
        if self.mode == Mode::PartialOnDuplicate {
            t.reinvitations[i].consumed = true;
        }
        if t.credentials.iter().any(|(c, _)| *c == credential) {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        if self.mode != Mode::NoConsume {
            t.reinvitations[i].consumed = true;
        }
        let target = if self.mode == Mode::CreatesPrincipal {
            let fresh = credential.clone();
            t.principals.push(fresh.clone());
            fresh
        } else {
            owner
        };
        t.credentials.push((credential, target.clone()));
        t.records.push(target.clone());
        PrincipalId::new(target).ok_or(StoreError::Unknown)
    }

    async fn record_registration_attempt(
        &self,
        _attempt: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn match_registration_attempt(
        &self,
        _replay: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }
}

impl InvitationContactSeed for Fake {
    async fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        _contact: &Contact,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.tables.lock().unwrap().invitations.push(Invitation {
            secret: SecretString::new(invitation.secret().expose().to_owned()),
            expires_at_ms,
            consumed: false,
        });
        Ok(())
    }
}

impl ReinvitationSeed for Fake {
    async fn seed_reinvitation(
        &self,
        reinvitation: &PresentedReinvitation,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.tables
            .lock()
            .unwrap()
            .reinvitations
            .push(Reinvitation {
                secret: SecretString::new(reinvitation.secret().expose().to_owned()),
                principal: principal.as_bytes().to_vec(),
                expires_at_ms,
                consumed: false,
            });
        Ok(())
    }
}

impl InvitationReadBack for Fake {
    async fn read_redeemed_contact(&self, _: &PrincipalId) -> Result<Option<String>, StoreError> {
        // 再招待の表は読まない。成功と読まれる値は返さない。
        Err(StoreError::Unknown)
    }

    async fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> Result<RedemptionEffects, StoreError> {
        let t = self.tables.lock().unwrap();
        let mine = |p: &Vec<u8>| principals.iter().any(|q| q.as_bytes() == p.as_slice());
        Ok(RedemptionEffects {
            principals: t.principals.iter().filter(|p| mine(p)).count(),
            credentials: t.credentials.iter().filter(|(_, p)| mine(p)).count(),
            records: t.records.iter().filter(|p| mine(p)).count(),
            // 偽の実装は本人 1 件につき連絡先・role・冪等の記録を 1 件ずつ持つ（連絡先つきの招待だけを置く。IDLK-26）。
            contacts: t.principals.iter().filter(|p| mine(p)).count(),
            roles: t.principals.iter().filter(|p| mine(p)).count(),
            attempts: t.principals.iter().filter(|p| mine(p)).count(),
        })
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::invitation::reinvitation_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(r: &TableRun) -> Vec<usize> {
    assert_eq!(r.executed(), 3, "0 件や欠けを合格と読まない（AUDB-6）");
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
fn creating_a_principal_is_detected() {
    assert!(failed_at(&run(Mode::CreatesPrincipal)).contains(&0));
}

#[test]
fn missing_consumption_is_detected() {
    assert_eq!(failed_at(&run(Mode::NoConsume)), vec![0, 1, 2]);
}

#[test]
fn skipping_the_owner_check_is_detected() {
    assert_eq!(failed_at(&run(Mode::SkipOwnerCheck)), vec![1]);
}

#[test]
fn inclusive_expiry_is_detected() {
    assert_eq!(failed_at(&run(Mode::ExpiryInclusive)), vec![1]);
}

#[test]
fn partial_change_on_duplicate_is_detected() {
    assert_eq!(failed_at(&run(Mode::PartialOnDuplicate)), vec![1]);
}

#[test]
fn non_uniform_rejection_is_detected() {
    assert_eq!(failed_at(&run(Mode::NonUniformRejection)), vec![1]);
}

#[test]
fn unserialized_redeem_is_detected_by_the_concurrent_case() {
    assert_eq!(failed_at(&run(Mode::Unserialized)), vec![2]);
}

#[test]
fn unknown_redeem_fails_every_case() {
    assert_eq!(failed_at(&run(Mode::Unknown)), vec![0, 1, 2]);
}
