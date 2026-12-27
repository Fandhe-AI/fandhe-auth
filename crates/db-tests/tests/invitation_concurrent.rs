//! ADB-6（AUDB-14）の失敗の注入・同時消費と `AUDB-53/injection-retry` を、試験専用の偽の実装で確かめる（TASK-592 3/4・TASK-620 3/4）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。正式な変異 M6-1 は `tests/mutation/invitation_m6_1.rs` が持つ。

use fandhe_auth_core::db_contract::{
    Contact, InvitationRedemption, InvitationStore, PresentedInvitation, PrincipalId, Recorded,
    Rejection, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    invitation::{
        InvitationContactSeed, InvitationInterruptedRedeem, InvitationReadBack, InvitationSeed,
        RedeemInjection, RedemptionEffects,
    },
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

fn run(make: impl Fn() -> Fake) -> TableRun {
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
    /// 連絡先つきの準備だけが成否不明。
    ContactSeedUnknown,
    /// 敗者が連絡先だけを書き残して「消費済み」を返す。
    LoserWritesContact,
    /// 連絡先の無い招待を受け入れる（IDLK-26 の前の挙動）。
    AcceptsContactless,
    /// 連絡先の無い招待を拒否するが、消費してしまう。
    ConsumesContactless,
    /// 連絡先の無い招待の準備だけが成否不明。
    ContactlessSeedUnknown,
    /// 本人 ID の重複を見ない。
    AcceptsDuplicatePrincipal,
    /// credential ID の重複を見ない。
    AcceptsDuplicateCredential,
    /// 連絡先の重複を見ない。
    AcceptsDuplicateContact,
    /// `state` の重複を見ない。
    AcceptsDuplicateState,
    /// 重複は拒否するが、途中の行を残す。
    DuplicateLeavesRows,
    /// 重複は拒否するが、新しい本人の側にだけ行を残す。
    DuplicateLeavesNewRows,
    /// 重複の拒否の後、同じ招待の受諾が通らない。
    DuplicateBlocksRetry,
    /// 重複は拒否するが、招待を消費する。
    DuplicateConsumes,
    /// 重複の拒否の種類が違う。
    DuplicateWrongKind,
    /// 連絡先の重複を比較用キーでなく元の値で判定する。
    RawContactUniqueness,
    /// 元の値の代わりに小文字化した連絡先を本人に固定する。
    StoresLowercasedContact,
    /// 保存先の一意は元の値だけで、比較用キーの重複は割り込みの前に読んで判定する。
    RawConstraintKeyCheckThenAct,
    /// 保存先の一意が無く、比較用キーの重複は割り込みの前に読んで判定する。
    NoConstraintKeyCheckThenAct,
    /// 重複は拒否するが、持ち主の連絡先を拒否した側の値に書き換える。
    RewritesOwnerOnDuplicate,
}

struct Row {
    secret: SecretString,
    consumed: bool,
    /// 招待に結び付いた連絡先（試験の値で実在しない）。
    contact: Option<Contact>,
    expires_at_ms: i64,
}

#[derive(Default)]
struct State {
    invitations: Vec<Row>,
    principals: Vec<Vec<u8>>,
    credentials: Vec<Vec<u8>>,
    records: Vec<Vec<u8>>,
    contacts: Vec<Vec<u8>>,
    roles: Vec<Vec<u8>>,
    attempts: Vec<Vec<u8>>,
    /// 一意の判定に使う値（比較用キー）。
    used_contacts: Vec<String>,
    /// 本人・本人に固定した値。
    stored: Vec<(Vec<u8>, String)>,
    states: Vec<Vec<u8>>,
    blocked: Vec<usize>,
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

    /// 招待の特定・期限・連絡先の有無の判定（IDLK-26）。連絡先の無い招待は消費せず「消費済み」と同じ拒否。
    fn gate(
        &self,
        s: &mut State,
        inv: &PresentedInvitation,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        let consumed = || StoreError::Rejected(Rejection::AlreadyConsumed);
        let i = Self::find(s, inv)
            .filter(|i| !s.invitations[*i].consumed)
            .ok_or_else(consumed)?;
        if now_ms >= s.invitations[i].expires_at_ms {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        if s.invitations[i].contact.is_none() && self.mode != Mode::AcceptsContactless {
            if self.mode == Mode::ConsumesContactless {
                s.invitations[i].consumed = true;
            }
            return Err(consumed());
        }
        Ok(i)
    }

    /// 全部を作業の入れ物に溜め、最後に 1 回のロックで反映する（正しい実装）。
    fn apply(
        &self,
        r: Recorded<InvitationRedemption>,
        now_ms: i64,
        stop: Option<RedeemInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = r.into_parts();
        self.apply_parts(&change, records.len(), now_ms, stop)
    }

    fn apply_parts(
        &self,
        change: &InvitationRedemption,
        records: usize,
        now_ms: i64,
        stop: Option<RedeemInjection>,
    ) -> Result<(), StoreError> {
        let principal = change.principal().as_bytes().to_vec();
        let cred = change
            .first_credential()
            .credential_id()
            .as_bytes()
            .to_vec();
        let mut s = self.state.lock().expect("lock");
        let state_id = change.state().as_bytes().to_vec();
        let i = match self.gate(&mut s, change.invitation(), now_ms) {
            Ok(i) => i,
            Err(e) => {
                let with_contact = Self::find(&s, change.invitation())
                    .is_some_and(|i| s.invitations[i].contact.is_some());
                if self.mode == Mode::LoserWritesContact
                    && with_contact
                    && e == StoreError::Rejected(Rejection::AlreadyConsumed)
                {
                    s.contacts.push(principal);
                }
                return Err(e);
            }
        };
        self.duplicate(&mut s, i, &principal, &cred, &state_id)?;
        let eager = self.mode == Mode::NoRollback;
        let has_contact = s.invitations[i].contact.is_some();
        for step in [
            RedeemInjection::AfterConsume,
            RedeemInjection::AfterPrincipal,
            RedeemInjection::AfterCredential,
            RedeemInjection::AfterContact,
            RedeemInjection::AfterRole,
            RedeemInjection::AfterAttempt,
            RedeemInjection::BeforeCommit,
        ] {
            if eager {
                match step {
                    RedeemInjection::AfterConsume => s.invitations[i].consumed = true,
                    RedeemInjection::AfterPrincipal => s.principals.push(principal.clone()),
                    RedeemInjection::AfterCredential => s.credentials.push(cred.clone()),
                    RedeemInjection::AfterContact => {
                        if has_contact {
                            if let Some(contact) = s.invitations[i].contact.clone() {
                                self.fix_contact(&mut s, &principal, &contact);
                            }
                            s.contacts.push(principal.clone());
                        }
                    }
                    RedeemInjection::AfterRole => s.roles.push(principal.clone()),
                    RedeemInjection::AfterAttempt => s.attempts.push(principal.clone()),
                    RedeemInjection::BeforeCommit => {
                        for _ in 0..records {
                            s.records.push(principal.clone());
                        }
                    }
                }
            }
            if stop == Some(step) {
                return match self.mode {
                    Mode::InjectionIgnored => {
                        if !eager {
                            self.commit(&mut s, i, &principal, &cred, records);
                            s.states.push(state_id);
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
            self.commit(&mut s, i, &principal, &cred, records);
        }
        s.states.push(state_id);
        Ok(())
    }

    /// 本人 ID・credential ID・連絡先・`state` の重複の判定（AUDB-15）。
    fn duplicate(
        &self,
        s: &mut State,
        i: usize,
        principal: &[u8],
        cred: &[u8],
        state_id: &[u8],
    ) -> Result<(), StoreError> {
        if s.blocked.contains(&i) {
            return Err(StoreError::Unknown);
        }
        let principal_dup = self.mode != Mode::AcceptsDuplicatePrincipal
            && s.principals.iter().any(|p| p == principal);
        let credential_dup = self.mode != Mode::AcceptsDuplicateCredential
            && s.credentials.iter().any(|c| c == cred);
        let contact_dup = !matches!(
            self.mode,
            Mode::AcceptsDuplicateContact | Mode::NoConstraintKeyCheckThenAct
        ) && s.invitations[i]
            .contact
            .as_ref()
            .is_some_and(|c| s.used_contacts.contains(&self.unique_value(c)));
        let state_dup =
            self.mode != Mode::AcceptsDuplicateState && s.states.iter().any(|x| x == state_id);
        if !(principal_dup || credential_dup || contact_dup || state_dup) {
            return Ok(());
        }
        match self.mode {
            Mode::RewritesOwnerOnDuplicate => {
                if let Some(new) = &s.invitations[i].contact {
                    for (_, stored) in &mut s.stored {
                        if stored.eq_ignore_ascii_case(new.as_str()) {
                            *stored = new.as_str().to_owned();
                        }
                    }
                }
            }
            Mode::DuplicateLeavesRows => s.roles.push(principal.to_vec()),
            Mode::DuplicateLeavesNewRows if !principal_dup => s.roles.push(principal.to_vec()),
            Mode::DuplicateBlocksRetry => s.blocked.push(i),
            Mode::DuplicateConsumes => s.invitations[i].consumed = true,
            Mode::DuplicateWrongKind => {
                return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
            }
            _ => {}
        }
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    }

    fn unique_value(&self, c: &Contact) -> String {
        if matches!(
            self.mode,
            Mode::RawContactUniqueness | Mode::RawConstraintKeyCheckThenAct
        ) {
            c.as_str().to_owned()
        } else {
            c.comparison_key().to_owned()
        }
    }

    /// 未消費で期限内の招待の連絡先の比較用キーが、固定済みの値と重なるか（読むだけ）。
    fn key_is_taken(&self, invitation: &PresentedInvitation, now_ms: i64) -> bool {
        let s = self.state.lock().expect("lock");
        Self::find(&s, invitation)
            .filter(|i| !s.invitations[*i].consumed && now_ms < s.invitations[*i].expires_at_ms)
            .and_then(|i| s.invitations[i].contact.as_ref())
            .is_some_and(|c| {
                s.stored
                    .iter()
                    .any(|(_, v)| v.eq_ignore_ascii_case(c.as_str()))
            })
    }

    /// 本人に固定する値と、一意の判定の値を足す。
    fn fix_contact(&self, s: &mut State, principal: &[u8], c: &Contact) {
        let stored = if self.mode == Mode::StoresLowercasedContact {
            c.as_str().to_ascii_lowercase()
        } else {
            c.as_str().to_owned()
        };
        s.stored.push((principal.to_vec(), stored));
        s.used_contacts.push(self.unique_value(c));
    }

    fn commit(&self, s: &mut State, i: usize, principal: &[u8], cred: &[u8], records: usize) {
        s.invitations[i].consumed = true;
        s.principals.push(principal.to_vec());
        s.credentials.push(cred.to_vec());
        if let Some(contact) = s.invitations[i].contact.clone() {
            self.fix_contact(s, principal, &contact);
            s.contacts.push(principal.to_vec());
        }
        s.roles.push(principal.to_vec());
        s.attempts.push(principal.to_vec());
        for _ in 0..records {
            s.records.push(principal.to_vec());
        }
    }
}

impl InvitationSeed for Fake {
    fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let r = if matches!(self.mode, Mode::SeedUnknown | Mode::ContactlessSeedUnknown) {
            Err(StoreError::Unknown)
        } else {
            self.state.lock().expect("lock").invitations.push(Row {
                secret: SecretString::new(invitation.secret().expose().to_owned()),
                consumed: false,
                contact: None,
                expires_at_ms,
            });
            Ok(())
        };
        std::future::ready(r)
    }
}

impl InvitationContactSeed for Fake {
    fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let r = if matches!(self.mode, Mode::SeedUnknown | Mode::ContactSeedUnknown) {
            Err(StoreError::Unknown)
        } else {
            self.state.lock().expect("lock").invitations.push(Row {
                secret: SecretString::new(invitation.secret().expose().to_owned()),
                consumed: false,
                contact: Some(contact.clone()),
                expires_at_ms,
            });
            Ok(())
        };
        std::future::ready(r)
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
    fn record_registration_attempt(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RegistrationAttempt,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        // 成功と読まれる値は返さない。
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
        // 成功・本人 ID と読まれる値は返さない。
        std::future::ready(Err(StoreError::Unknown))
    }
    async fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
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
                    let mut s = self.state.lock().expect("lock");
                    self.gate(&mut s, change.invitation(), now_ms)
                };
                yield_once().await;
                let i = i?;
                let state_id = change.state().as_bytes().to_vec();
                let mut s = self.state.lock().expect("lock");
                self.duplicate(&mut s, i, &principal, &cred, &state_id)?;
                self.commit(&mut s, i, &principal, &cred, records.len());
                s.states.push(state_id);
                return Ok(());
            }
            if matches!(
                self.mode,
                Mode::RawConstraintKeyCheckThenAct | Mode::NoConstraintKeyCheckThenAct
            ) {
                let (change, records) = redemption.into_parts();
                let seen = self.key_is_taken(change.invitation(), now_ms);
                yield_once().await;
                if seen {
                    return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
                }
                return self.apply_parts(&change, records.len(), now_ms, None);
            }
            match self.apply(redemption, now_ms, None) {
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
        now_ms: i64,
        at: RedeemInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(self.apply(redemption, now_ms, Some(at)))
    }
}

impl InvitationReadBack for Fake {
    async fn read_redeemed_contact(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<String>, StoreError> {
        let s = self.state.lock().expect("lock");
        let stored = s.stored.iter().find(|(p, _)| p == principal.as_bytes());
        Ok(stored.map(|(_, v)| v.clone()))
    }

    fn count_redemption_effects(
        &self,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<RedemptionEffects, StoreError>> + Send {
        let r = if self.mode == Mode::ReadBackZero {
            RedemptionEffects {
                principals: 0,
                credentials: 0,
                records: 0,
                contacts: 0,
                roles: 0,
                attempts: 0,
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
                contacts: s.contacts.iter().filter(|p| hit(p)).count(),
                roles: s.roles.iter().filter(|p| hit(p)).count(),
                attempts: s.attempts.iter().filter(|p| hit(p)).count(),
            }
        };
        std::future::ready(Ok(r))
    }
}

fn failed(r: &TableRun) -> Vec<usize> {
    (0..r.executed())
        .filter(|i| r.outcomes()[*i].failure().is_some())
        .collect()
}

#[test]
fn correct_store_passes() {
    let r = run(|| Fake::new(Mode::Correct));
    assert_eq!((r.executed(), r.failed()), (7, 0));
}

#[test]
fn injection_defects_fail_only_the_injection_case() {
    for mode in [
        Mode::NoRollback,
        Mode::InjectionIgnored,
        Mode::InjectionRejected,
    ] {
        let r = run(|| Fake::new(mode));
        assert_eq!(failed(&r), vec![0, 2]);
    }
}

#[test]
fn check_then_act_fails_only_the_concurrent_cases() {
    // 連絡先つきの同時消費（AUDB-53/concurrent）も同じ欠陥を見つける。連絡先と期限の確認は順に行うので、連絡先の無い招待のケースは通る。
    let r = run(|| Fake::new(Mode::CheckThenAct));
    assert_eq!(failed(&r), vec![1, 3]);
}

#[test]
fn contact_seed_unknown_fails_every_case() {
    // 連絡先つきの準備が成否不明なら、成功に数えず全てのケースが不合格になる（AUDB-28・IDLK-26）。
    let r = run(|| Fake::new(Mode::ContactSeedUnknown));
    assert_eq!(failed(&r), vec![0, 1, 2, 3, 4, 5, 6]);
}

#[test]
fn loser_writing_contact_fails_only_the_contact_cases() {
    // 敗者が連絡先だけを残すと、連絡先つきの再試行と同時消費だけが不合格になる（AUDB-53）。
    let r = run(|| Fake::new(Mode::LoserWritesContact));
    assert_eq!(failed(&r), vec![1, 2, 3]);
}

#[test]
fn losers_with_other_errors_fail_every_case() {
    // 再提示の拒否も同じ誤りになるので、注入のケースの再提示の確かめにも掛かる。
    for mode in [Mode::LoserRetryable, Mode::LoserUnknown] {
        let r = run(|| Fake::new(mode));
        assert_eq!(failed(&r), vec![0, 1, 2, 3, 4]);
    }
}

#[test]
fn read_back_zero_fails_every_case() {
    let r = run(|| Fake::new(Mode::ReadBackZero));
    assert_eq!(failed(&r), vec![0, 1, 2, 3, 4, 5, 6]);
}

#[test]
fn unknown_seed_is_a_failure() {
    let r = run(|| Fake::new(Mode::SeedUnknown));
    assert_eq!((r.executed(), r.failed()), (7, 7));
}

#[test]
fn failure_reasons_do_not_contain_secret_parts() {
    for mode in [
        Mode::NoRollback,
        Mode::CheckThenAct,
        Mode::SeedUnknown,
        Mode::ContactSeedUnknown,
        Mode::LoserWritesContact,
        Mode::AcceptsContactless,
        Mode::ConsumesContactless,
        Mode::ContactlessSeedUnknown,
    ] {
        let r = run(|| Fake::new(mode));
        for o in r.outcomes() {
            let msg = o.failure().unwrap_or("");
            let longest = msg
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 32);
        }
    }
}

#[test]
fn contactless_defects_fail_only_the_contactless_case() {
    // 連絡先の無い招待を受け入れる・拒否しても消費する・準備だけが成否不明、のどれも IDLK-26 のケースだけが検知する。
    for mode in [
        Mode::AcceptsContactless,
        Mode::ConsumesContactless,
        Mode::ContactlessSeedUnknown,
    ] {
        let r = run(|| Fake::new(mode));
        assert_eq!(failed(&r), vec![4]);
    }
}

#[test]
fn duplicate_defects_fail_the_duplicate_case() {
    for (mode, reason) in [
        (
            Mode::AcceptsDuplicatePrincipal,
            "Principal attempt 0: duplicate not already_registered",
        ),
        (
            Mode::AcceptsDuplicateCredential,
            "Credential attempt 0: duplicate not already_registered",
        ),
        (
            Mode::AcceptsDuplicateContact,
            "Contact attempt 0: duplicate not already_registered",
        ),
        (
            Mode::AcceptsDuplicateState,
            "State attempt 0: duplicate not already_registered",
        ),
        (
            Mode::DuplicateLeavesRows,
            "Principal attempt 0: existing rows changed",
        ),
        (
            Mode::DuplicateLeavesNewRows,
            "Credential attempt 0: partial rows left",
        ),
        (
            Mode::DuplicateBlocksRetry,
            "Principal attempt 0: retry did not complete",
        ),
        (
            Mode::DuplicateConsumes,
            "Principal attempt 0: invitation was consumed",
        ),
        (
            Mode::DuplicateWrongKind,
            "Principal attempt 0: duplicate not already_registered",
        ),
    ] {
        let r = run(|| Fake::new(mode));
        // 変種のケース（[6]）も連絡先の重複を通すので、下の欠陥はそこでも落ちる。
        let expected = if matches!(
            mode,
            Mode::AcceptsDuplicateContact
                | Mode::DuplicateLeavesRows
                | Mode::DuplicateLeavesNewRows
                | Mode::DuplicateConsumes
                | Mode::DuplicateWrongKind
        ) {
            vec![5, 6]
        } else {
            vec![5]
        };
        assert_eq!(failed(&r), expected);
        assert_eq!(r.outcomes()[5].failure(), Some(reason));
    }
}

/// 連絡先の値の扱いを壊した実装は、変種のケースだけが落ちる。
#[test]
fn contact_value_mutants_are_detected_by_the_case_variant_case() {
    for (mode, reason) in [
        (
            Mode::RawContactUniqueness,
            "attempt 0: case variant not already_registered",
        ),
        (
            Mode::StoresLowercasedContact,
            "attempt 0: stored value differs",
        ),
    ] {
        let r = run(move || Fake::new(mode));
        assert_eq!((r.executed(), r.failed()), (7, 1));
        assert_eq!(r.outcomes()[6].failure(), Some(reason));
    }
}

/// 1 件ずつの受諾は通り、割り込みが決まっている同時の受諾だけで落ちる。
#[test]
fn key_check_then_act_is_detected_by_the_concurrent_variants() {
    for (mode, successes) in [
        (Mode::RawConstraintKeyCheckThenAct, 3),
        (Mode::NoConstraintKeyCheckThenAct, 64),
    ] {
        let r = run(move || Fake::new(mode));
        assert_eq!((r.executed(), r.failed()), (7, 1));
        let reason = format!(
            "attempt 0: concurrent success={successes} already_registered={} of 64",
            64 - successes
        );
        assert_eq!(r.outcomes()[6].failure(), Some(reason.as_str()));
    }
}

#[test]
fn rewriting_the_owner_on_rejection_is_detected_by_the_case_variant_case() {
    let r = run(|| Fake::new(Mode::RewritesOwnerOnDuplicate));
    assert_eq!((r.executed(), r.failed()), (7, 1));
    assert_eq!(
        r.outcomes()[6].failure(),
        Some("attempt 0: existing contact changed")
    );
}
