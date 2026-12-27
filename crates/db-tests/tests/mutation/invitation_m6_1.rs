//! 変異 M6-1: 消費・本人の作成・credential・連絡先・role・冪等の記録・記録を別々の自動 commit にする
//! （TASK-592 4/4・TASK-620 3/4。ADB-6・AUDB-14・AUDB-53）。
//!
//! 変異の定義は spec の `02-poc-plan.md` の ADB-6 の行。模擬が表すのは別々の自動 commit の部分だけで、
//! 消費は条件付きの 1 文のまま残す。参照実装・模擬での検知は組込み先の合格にも `AUDB-14` の確定にも数えない（ACPT-7）。
//! 全数の常設は TASK-627、公開の提供形は TASK-718。不合格の理由に値・ID を入れない（SECR-23）。

use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::{block_on, yield_once};
use fandhe_auth_core::db_contract::{
    Contact, InvitationRedemption, InvitationStore, PresentedInvitation, PrincipalId, Recorded,
    RegistrationBinding, Rejection, StoreError, WebauthnStateId,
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

/// 招待の行。`Debug` は実装しない（SECR-10・SECR-29・SECR-32）。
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
    /// 一意性の判定に使う値。
    credential_ids: Vec<Vec<u8>>,
    /// 一意の判定は比較用キー。
    used_contacts: Vec<String>,
    /// 本人・本人に固定した値。
    stored: Vec<(Vec<u8>, String)>,
    states: Vec<Vec<u8>>,
}

/// 対照と変異の差は `autocommit` だけ。lock は await の向こうへ持ち越さない。
struct Invitations {
    autocommit: bool,
    state: Mutex<State>,
}

impl Invitations {
    fn new(autocommit: bool) -> Self {
        Self {
            autocommit,
            state: Mutex::default(),
        }
    }

    /// 期限切れは `Expired`。連絡先の無い招待は消費せず `AlreadyConsumed`（IDLK-26）。
    fn gate(row: &Row, now_ms: i64) -> Result<(), StoreError> {
        if now_ms >= row.expires_at_ms {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        if row.contact.is_none() {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        Ok(())
    }

    /// 条件付きの消費。未消費でなければ `AlreadyConsumed`。結び付いた連絡先を返す。
    fn consume(
        &self,
        inv: &PresentedInvitation,
        now_ms: i64,
    ) -> Result<Option<Contact>, StoreError> {
        let mut s = self.state.lock().expect("lock");
        let row = s
            .invitations
            .iter_mut()
            .find(|r| r.secret.expose() == inv.secret().expose())
            .filter(|r| !r.consumed)
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        Self::gate(row, now_ms)?;
        row.consumed = true;
        Ok(row.contact.clone())
    }

    /// 一意の値を足す。既にあれば `AlreadyRegistered`。
    fn unique<T: PartialEq + Clone>(rows: &mut Vec<T>, v: &T) -> Result<(), StoreError> {
        if rows.contains(v) {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        rows.push(v.clone());
        Ok(())
    }

    /// 自動 commit の 1 文として、`pick` が選ぶ表へ 1 行足す。
    async fn push_row(&self, pick: fn(&mut State) -> &mut Vec<Vec<u8>>, p: &[u8]) {
        yield_once().await;
        pick(&mut self.state.lock().expect("lock")).push(p.to_vec());
    }

    fn has_principal(&self, p: &[u8]) -> bool {
        let s = self.state.lock().expect("lock");
        s.principals.iter().any(|x| x == p)
    }

    async fn redeem(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        stop: Option<RedeemInjection>,
    ) -> Result<(), StoreError> {
        let (change, records) = redemption.into_parts();
        let principal = change.principal().as_bytes().to_vec();
        let cred = change
            .first_credential()
            .credential_id()
            .as_bytes()
            .to_vec();
        let state_id = change.state().as_bytes().to_vec();
        let injected = Err(StoreError::Unknown);
        if !self.autocommit {
            // 1 往復で全部を適用する。注入では何も残さない。
            yield_once().await;
            let mut s = self.state.lock().expect("lock");
            let row = s
                .invitations
                .iter()
                .position(|r| r.secret.expose() == change.invitation().secret().expose())
                .filter(|i| !s.invitations[*i].consumed)
                .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
            Self::gate(&s.invitations[row], now_ms)?;
            if stop.is_some() {
                return injected;
            }
            let contact = s.invitations[row].contact.clone();
            let duplicated = s.principals.contains(&principal)
                || s.credential_ids.contains(&cred)
                || s.states.contains(&state_id)
                || contact
                    .as_ref()
                    .is_some_and(|c| s.used_contacts.iter().any(|u| u == c.comparison_key()));
            if duplicated {
                return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
            }
            s.invitations[row].consumed = true;
            s.principals.push(principal.clone());
            s.credentials.push(principal.clone());
            s.credential_ids.push(cred);
            s.states.push(state_id);
            if let Some(c) = contact {
                s.used_contacts.push(c.comparison_key().to_owned());
                s.stored.push((principal.clone(), c.as_str().to_owned()));
                s.contacts.push(principal.clone());
            }
            s.roles.push(principal.clone());
            s.attempts.push(principal.clone());
            s.records.extend(records.iter().map(|_| principal.clone()));
            return Ok(());
        }
        // 文 1: 消費。
        yield_once().await;
        let contact = self.consume(change.invitation(), now_ms)?;
        if stop == Some(RedeemInjection::AfterConsume) {
            return injected;
        }
        // 文 2: 本人（一意の違反はその文で拒否し、前の文は残る）。
        if self.has_principal(&principal) {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        self.push_row(|s| &mut s.principals, &principal).await;
        if stop == Some(RedeemInjection::AfterPrincipal) {
            return injected;
        }
        // 文 3: credential。
        Self::unique(&mut self.state.lock().expect("lock").credential_ids, &cred)?;
        self.push_row(|s| &mut s.credentials, &principal).await;
        if stop == Some(RedeemInjection::AfterCredential) {
            return injected;
        }
        // 文 4: 連絡先（あれば）。
        if let Some(c) = contact {
            let key = c.comparison_key().to_owned();
            Self::unique(&mut self.state.lock().expect("lock").used_contacts, &key)?;
            let row = (principal.clone(), c.as_str().to_owned());
            self.state.lock().expect("lock").stored.push(row);
            self.push_row(|s| &mut s.contacts, &principal).await;
        }
        if stop == Some(RedeemInjection::AfterContact) {
            return injected;
        }
        // 文 5: role。
        self.push_row(|s| &mut s.roles, &principal).await;
        if stop == Some(RedeemInjection::AfterRole) {
            return injected;
        }
        // 文 6: 冪等の記録。
        Self::unique(&mut self.state.lock().expect("lock").states, &state_id)?;
        self.push_row(|s| &mut s.attempts, &principal).await;
        if stop == Some(RedeemInjection::AfterAttempt) {
            return injected;
        }
        // 文 7: 記録。
        yield_once().await;
        self.state
            .lock()
            .expect("lock")
            .records
            .extend(records.iter().map(|_| principal.clone()));
        if stop == Some(RedeemInjection::BeforeCommit) {
            return injected;
        }
        Ok(())
    }
}

impl InvitationStore for Invitations {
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
        self.redeem(redemption, now_ms, None).await
    }
}

impl InvitationSeed for Invitations {
    fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.state.lock().expect("lock").invitations.push(Row {
            secret: SecretString::new(invitation.secret().expose().to_owned()),
            consumed: false,
            expires_at_ms,
            contact: None,
        });
        std::future::ready(Ok(()))
    }
}

impl InvitationContactSeed for Invitations {
    fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.state.lock().expect("lock").invitations.push(Row {
            secret: SecretString::new(invitation.secret().expose().to_owned()),
            consumed: false,
            expires_at_ms,
            contact: Some(contact.clone()),
        });
        std::future::ready(Ok(()))
    }
}

impl InvitationInterruptedRedeem for Invitations {
    async fn redeem_invitation_interrupted(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        at: RedeemInjection,
    ) -> Result<(), StoreError> {
        self.redeem(redemption, now_ms, Some(at)).await
    }
}

impl InvitationReadBack for Invitations {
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
        let s = self.state.lock().expect("lock");
        let n = |rows: &[Vec<u8>]| {
            rows.iter()
                .filter(|p| principals.iter().any(|x| x.as_bytes() == p.as_slice()))
                .count()
        };
        let r = RedemptionEffects {
            principals: n(&s.principals),
            credentials: n(&s.credentials),
            records: n(&s.records),
            contacts: n(&s.contacts),
            roles: n(&s.roles),
            attempts: n(&s.attempts),
        };
        std::future::ready(Ok(r))
    }
}

const M6_1: Mutant = Mutant {
    id: "M6-1",
    shape: Shape::SeparateAutocommit,
    targets: &["ADB-6/injection", "AUDB-53/injection-retry"],
};

fn tx() -> Invitations {
    Invitations::new(false)
}

/// 変異 M6-1。全 7 文を別々の自動 commit にする。
fn m6_1() -> Invitations {
    Invitations::new(true)
}

fn run(make: fn() -> Invitations) -> TableRun {
    block_on(run_cases("m6-1", make, &contract::invitation::cases()))
}

fn detection(mutant: fn() -> Invitations, targets: &'static [&'static str]) -> Detection {
    let m = Mutant {
        id: "M6-1",
        shape: Shape::SeparateAutocommit,
        targets,
    };
    block_on(run_mutant(
        ("tx", tx, &contract::invitation::cases()),
        (&m, mutant, &contract::invitation::cases()),
    ))
}

#[test]
fn m6_1_is_detected_by_injection_case() {
    assert_eq!(
        detection(m6_1, M6_1.targets),
        Detection::Detected {
            failed: vec![
                "ADB-6/injection",
                "AUDB-53/injection-retry",
                "AUDB-15/redeem-duplicate-rolls-back",
                "AUDB-15/redeem-contact-case-variant"
            ]
        }
    );
    let r = run(m6_1);
    assert_eq!((r.executed(), r.failed()), (7, 4));
}

#[test]
fn tx_store_passes_and_is_undetected_as_mutant() {
    let r = run(tx);
    assert_eq!((r.executed(), r.failed()), (7, 0));
    assert_eq!(
        detection(tx, M6_1.targets),
        Detection::Undetected { failed: vec![] }
    );
}

#[test]
fn concurrent_case_alone_does_not_detect_m6_1() {
    // 消費は条件付きの 1 文のままなので、同時消費のケースでは見えない。
    assert_eq!(
        detection(m6_1, &["ADB-6/concurrent"]),
        Detection::Undetected {
            failed: vec![
                "ADB-6/injection",
                "AUDB-53/injection-retry",
                "AUDB-15/redeem-duplicate-rolls-back",
                "AUDB-15/redeem-contact-case-variant"
            ]
        }
    );
}

#[test]
fn contact_concurrent_case_alone_does_not_detect_m6_1() {
    // 連絡先つきの同時消費（AUDB-53）も、消費が条件付きの 1 文のままなら見えない。
    assert_eq!(
        detection(m6_1, &["AUDB-53/concurrent"]),
        Detection::Undetected {
            failed: vec![
                "ADB-6/injection",
                "AUDB-53/injection-retry",
                "AUDB-15/redeem-duplicate-rolls-back",
                "AUDB-15/redeem-contact-case-variant"
            ]
        }
    );
}

fn redemption(
    secret: &str,
    tag: u8,
) -> (
    PresentedInvitation,
    Recorded<InvitationRedemption>,
    PrincipalId,
) {
    use fandhe_auth_core::db_contract::{ChangeKind, CredentialId};
    let inv = || PresentedInvitation::new(SecretString::new(secret.to_owned())).expect("inv");
    let p = PrincipalId::new(vec![0xD1, tag, 1]).expect("principal");
    let c = CredentialId::new(vec![0xD2, tag, 2]).expect("credential");
    let r = Recorded::new(
        InvitationRedemption::new(
            inv(),
            p.clone(),
            c,
            WebauthnStateId::new(vec![0xD3, tag, 3]).expect("state"),
            RegistrationBinding::new(SecretString::new(format!("b{secret}"))).expect("binding"),
        ),
        ChangeKind::PrincipalCreation,
    );
    (inv(), r, p)
}

/// 注入点が何文目の後か（消費 = 0、本人 = 1、…、冪等の記録 = 5、commit 直前 = 6）。
fn n_at(at: RedeemInjection) -> usize {
    match at {
        RedeemInjection::AfterConsume => 0,
        RedeemInjection::AfterPrincipal => 1,
        RedeemInjection::AfterCredential => 2,
        RedeemInjection::AfterContact => 3,
        RedeemInjection::AfterRole => 4,
        RedeemInjection::AfterAttempt => 5,
        _ => 6,
    }
}

#[test]
fn each_injection_point_leaves_partial_state_on_m6_1() {
    for (n, at) in [
        RedeemInjection::AfterConsume,
        RedeemInjection::AfterPrincipal,
        RedeemInjection::AfterCredential,
        RedeemInjection::AfterContact,
        RedeemInjection::AfterRole,
        RedeemInjection::AfterAttempt,
        RedeemInjection::BeforeCommit,
    ]
    .into_iter()
    .enumerate()
    {
        for make in [m6_1 as fn() -> Invitations, tx] {
            let store = make();
            // SECR-23: 招待の値は実行時に作る。
            let secret = format!("{:x}", std::process::id() as u64 * 7919 + n as u64);
            let (inv, r1, p) = redemption(&secret, n as u8);
            let contact = Contact::new(format!("u{secret}@example.invalid")).expect("contact");
            block_on(store.seed_invitation_with_contact(&inv, &contact, 1_000_000)).expect("seed");
            let r = block_on(store.redeem_invitation_interrupted(r1, 1_000, at));
            assert_eq!(r, Err(StoreError::Unknown));
            let left = block_on(store.count_redemption_effects(std::slice::from_ref(&p)))
                .expect("read back");
            let (_, r2, _) = redemption(&secret, n as u8);
            let retry = block_on(store.redeem_invitation(r2, 1_000));
            if store.autocommit {
                if at == RedeemInjection::AfterConsume {
                    assert_eq!(left.principals, 0);
                    assert_eq!(retry, Err(StoreError::Rejected(Rejection::AlreadyConsumed)));
                } else {
                    // 各文の後に残る行を点ごとに 1 件ずつ確かめる（AUDB-53）。
                    let upto = |k: usize| usize::from(n_at(at) >= k);
                    assert_eq!(left.principals, upto(1));
                    assert_eq!(left.credentials, upto(2));
                    assert_eq!(left.contacts, upto(3));
                    assert_eq!(left.roles, upto(4));
                    assert_eq!(left.attempts, upto(5));
                    assert_eq!(left.records != 0, at == RedeemInjection::BeforeCommit);
                }
            } else {
                assert_eq!(
                    left,
                    RedemptionEffects {
                        principals: 0,
                        credentials: 0,
                        records: 0,
                        contacts: 0,
                        roles: 0,
                        attempts: 0
                    }
                );
                assert_eq!(retry, Ok(()));
            }
        }
    }
}

#[test]
fn summary_records_m6_1() {
    let mut summary = MutationSummary::default();
    summary.push(&M6_1, detection(m6_1, M6_1.targets));
    assert_eq!((summary.executed(), summary.undetected()), (1, 0));
}

#[test]
fn failure_reasons_do_not_contain_secret_parts() {
    for make in [m6_1 as fn() -> Invitations, tx] {
        for o in run(make).outcomes() {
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
