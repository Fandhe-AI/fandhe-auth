//! 招待の登録の再送の照合のケースを、試験専用の偽の実装で確かめる（TASK-718。LIFE-11・THRT-25）。
//! 偽の実装はメモリ実装でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    Contact, InvitationRedemption, InvitationStore, PresentedInvitation, PrincipalId, Recorded,
    RegistrationAttempt, RegistrationReplay, ReinvitationRedemption, Rejection, StoreError,
    WebauthnStateId,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::invitation::{
    InvitationContactSeed, InvitationReadBack, RedemptionEffects,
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

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 照合で `state` を見ない。
    IgnoresState,
    /// 照合で招待を見ない。
    IgnoresInvitation,
    /// 照合で credential を見ない。
    IgnoresCredential,
    /// 照合で結び付けを見ない。
    IgnoresBinding,
    /// `state` だけで本人を返す。
    StateOnly,
    /// 一部の一致を拒否で返す。
    PartialRejected,
    /// 一部の一致を成否不明で返す。
    PartialUnknown,
    /// 記録が無いと拒否を返す。
    MissingRejected,
    /// 常に不一致。
    AlwaysNone,
    /// 招待の消費で冪等の記録を書かない。
    NoAttemptOnRedeem,
    /// 照合が行を書く。
    MatchWrites,
    /// 招待の期限以後は一致しても返さない。
    NoneAfterExpiry,
    /// 期限切れで拒みながら冪等の記録を残す。
    AttemptOnExpired,
    /// 同じ `state` を上書きして成功を返す。
    OverwriteOk,
    /// 同じ `state` を上書きしてから「登録済み」を返す。
    OverwriteRejected,
    /// 本人が居なくても記録の行を作る。
    NoOwnerCheck,
    /// 本人が居ないと本人を作る。
    CreatesOwner,
    /// 成功を返して何も書かない。
    NoWrite,
    /// 変更記録だけ捨てる。
    DropRecords,
}

struct Invitation {
    secret: SecretString,
    expires_at_ms: i64,
    consumed: bool,
}

struct Attempt {
    state: WebauthnStateId,
    invitation: SecretString,
    principal: PrincipalId,
    credential: Vec<u8>,
    binding: SecretString,
    expires_at_ms: i64,
}

#[derive(Default)]
struct Tables {
    invitations: Vec<Invitation>,
    principals: Vec<Vec<u8>>,
    credentials: Vec<Vec<u8>>,
    records: Vec<Vec<u8>>,
    attempts: Vec<Attempt>,
    /// 消費に渡された時刻の最大値。
    latest_ms: i64,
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

fn copy(secret: &SecretString) -> SecretString {
    SecretString::new(secret.expose().to_owned())
}

fn rejected(r: Rejection) -> StoreError {
    StoreError::Rejected(r)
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
        t.latest_ms = t.latest_ms.max(now_ms);
        let secret = change.invitation().secret();
        let Some(i) = t
            .invitations
            .iter()
            .position(|i| i.secret.expose() == secret.expose() && !i.consumed)
        else {
            return Err(rejected(Rejection::AlreadyConsumed));
        };
        let expires_at_ms = t.invitations[i].expires_at_ms;
        let attempt = Attempt {
            state: change.state().clone(),
            invitation: copy(secret),
            principal: change.principal().clone(),
            credential: change
                .first_credential()
                .credential_id()
                .as_bytes()
                .to_vec(),
            binding: copy(change.binding().secret()),
            expires_at_ms,
        };
        if now_ms >= expires_at_ms {
            if self.mode == Mode::AttemptOnExpired {
                t.attempts.push(attempt);
            }
            return Err(rejected(Rejection::Expired));
        }
        t.invitations[i].consumed = true;
        let p = change.principal().as_bytes().to_vec();
        t.principals.push(p.clone());
        t.credentials.push(p.clone());
        t.records.push(p);
        if self.mode != Mode::NoAttemptOnRedeem {
            t.attempts.push(attempt);
        }
        Ok(())
    }

    async fn redeem_reinvitation(
        &self,
        _redemption: Recorded<ReinvitationRedemption>,
        _now_ms: i64,
    ) -> Result<PrincipalId, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn record_registration_attempt(
        &self,
        attempt: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        let (change, _records) = attempt.into_parts();
        if self.mode == Mode::NoWrite {
            return Ok(());
        }
        let mut t = self.tables.lock().unwrap();
        let p = change.principal().as_bytes().to_vec();
        if !t.principals.contains(&p) {
            match self.mode {
                Mode::NoOwnerCheck => {}
                Mode::CreatesOwner => t.principals.push(p.clone()),
                _ => return Err(rejected(Rejection::AlreadyConsumed)),
            }
        }
        let row = Attempt {
            state: change.state().clone(),
            invitation: copy(change.invitation().secret()),
            principal: change.principal().clone(),
            credential: change.credential().as_bytes().to_vec(),
            binding: copy(change.binding().secret()),
            expires_at_ms: i64::MAX,
        };
        match t.attempts.iter().position(|a| a.state == *change.state()) {
            Some(i) => match self.mode {
                Mode::OverwriteOk => t.attempts[i] = row,
                Mode::OverwriteRejected => {
                    t.attempts[i] = row;
                    return Err(rejected(Rejection::AlreadyRegistered));
                }
                _ => return Err(rejected(Rejection::AlreadyRegistered)),
            },
            None => t.attempts.push(row),
        }
        if self.mode != Mode::DropRecords {
            t.records.push(p);
        }
        Ok(())
    }

    async fn match_registration_attempt(
        &self,
        replay: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        if self.mode == Mode::AlwaysNone {
            return Ok(None);
        }
        let mode = self.mode;
        let mut t = self.tables.lock().unwrap();
        let hit = t.attempts.iter().find(|a| {
            let state = a.state == *replay.state();
            if mode == Mode::StateOnly {
                return state;
            }
            (mode == Mode::IgnoresState || state)
                && (mode == Mode::IgnoresInvitation
                    || a.invitation.expose() == replay.invitation().secret().expose())
                && (mode == Mode::IgnoresCredential
                    || a.credential == replay.credential().as_bytes())
                && (mode == Mode::IgnoresBinding
                    || a.binding.expose() == replay.binding().secret().expose())
        });
        let Some((principal, expires_at_ms)) = hit.map(|a| (a.principal.clone(), a.expires_at_ms))
        else {
            let partial = t.attempts.iter().any(|a| a.state == *replay.state());
            return match mode {
                Mode::PartialRejected if partial => Err(rejected(Rejection::AlreadyConsumed)),
                Mode::PartialUnknown if partial => Err(StoreError::Unknown),
                Mode::MissingRejected if !partial => Err(rejected(Rejection::AlreadyConsumed)),
                _ => Ok(None),
            };
        };
        if mode == Mode::NoneAfterExpiry && t.latest_ms >= expires_at_ms {
            return Ok(None);
        }
        if mode == Mode::MatchWrites {
            t.records.push(principal.as_bytes().to_vec());
        }
        Ok(Some(principal))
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
            secret: copy(invitation.secret()),
            expires_at_ms,
            consumed: false,
        });
        Ok(())
    }
}

impl InvitationReadBack for Fake {
    async fn read_redeemed_contact(&self, _: &PrincipalId) -> Result<Option<String>, StoreError> {
        // 再送の照合の表は読まない。成功と読まれる値は返さない。
        Err(StoreError::Unknown)
    }

    async fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> Result<RedemptionEffects, StoreError> {
        let t = self.tables.lock().unwrap();
        let mine = |p: &[u8]| principals.iter().any(|q| q.as_bytes() == p);
        let count = |rows: &[Vec<u8>]| rows.iter().filter(|p| mine(p)).count();
        Ok(RedemptionEffects {
            principals: count(&t.principals),
            credentials: count(&t.credentials),
            records: count(&t.records),
            // 偽の実装は本人 1 件につき連絡先・role を 1 件ずつ持つ。
            contacts: count(&t.principals),
            roles: count(&t.principals),
            attempts: t
                .attempts
                .iter()
                .filter(|a| mine(a.principal.as_bytes()))
                .count(),
        })
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::invitation::replay::replay_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。
fn failed_at(mode: Mode) -> Vec<usize> {
    let r = run(mode);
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
    assert_eq!(failed_at(Mode::Correct), Vec::<usize>::new());
}

#[test]
fn ignoring_one_of_the_four_values_is_detected() {
    assert_eq!(failed_at(Mode::IgnoresState), vec![1, 3]);
    assert_eq!(failed_at(Mode::IgnoresInvitation), vec![1]);
    assert_eq!(failed_at(Mode::IgnoresCredential), vec![1]);
    assert_eq!(failed_at(Mode::IgnoresBinding), vec![1, 2]);
    assert_eq!(failed_at(Mode::StateOnly), vec![1, 2, 3]);
}

#[test]
fn distinguishable_mismatches_are_detected() {
    assert_eq!(failed_at(Mode::PartialRejected), vec![1, 2, 3]);
    assert_eq!(failed_at(Mode::PartialUnknown), vec![1, 2, 3]);
    assert_eq!(failed_at(Mode::MissingRejected), vec![1, 2, 3]);
}

#[test]
fn not_returning_the_recorded_principal_is_detected() {
    assert_eq!(failed_at(Mode::AlwaysNone), vec![0, 1, 2, 3]);
    assert_eq!(failed_at(Mode::NoAttemptOnRedeem), vec![0, 1, 2, 3]);
}

#[test]
fn writing_on_match_is_detected() {
    assert_eq!(failed_at(Mode::MatchWrites), vec![0, 3]);
}

#[test]
fn expiry_mistakes_are_detected() {
    assert_eq!(failed_at(Mode::NoneAfterExpiry), vec![2]);
    assert_eq!(failed_at(Mode::AttemptOnExpired), vec![2]);
}

#[test]
fn overwriting_the_same_state_is_detected() {
    assert_eq!(failed_at(Mode::OverwriteOk), vec![3]);
    assert_eq!(failed_at(Mode::OverwriteRejected), vec![3]);
}

#[test]
fn recording_without_an_owner_is_detected() {
    assert_eq!(failed_at(Mode::NoOwnerCheck), vec![3]);
    assert_eq!(failed_at(Mode::CreatesOwner), vec![3]);
}

#[test]
fn lost_writes_are_detected() {
    assert_eq!(failed_at(Mode::NoWrite), vec![3]);
    assert_eq!(failed_at(Mode::DropRecords), vec![3]);
}

#[test]
fn failure_reasons_do_not_contain_secret_parts() {
    for mode in [
        Mode::StateOnly,
        Mode::AlwaysNone,
        Mode::MatchWrites,
        Mode::OverwriteOk,
        Mode::CreatesOwner,
    ] {
        for o in run(mode).outcomes() {
            // 段の名前・番号だけ。16 桁以上の 16 進の連なり（値）を含まない。
            let longest = o
                .failure()
                .unwrap_or("")
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 16);
        }
    }
}
