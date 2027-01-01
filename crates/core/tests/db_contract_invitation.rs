//! TASK-592 1/4: 招待の消費・本人の作成・最初の credential の登録が 1 操作で実装・呼び出せる（AUDB-14）。
//!
//! 〔モック〕。契約の形が使えることの確認だけで、AUDB-14 の充足の根拠にならない（ACPT-7）。
//! 失敗の注入・同時の消費は 3/4、変異の検知は 4/4。

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, Contact, CredentialId,
    InvitationIssuance, InvitationRedemption, InvitationStore, PresentedInvitation, PrincipalId,
    PrincipalRole, Recorded, RegistrationBinding, Rejection, SessionId, StoreError,
    WebauthnStateId,
};
use fandhe_auth_secret::SecretString;

/// SECR-23: 模擬の秘密値は実行時に作り、ソースにリテラルを置かない。
fn gen_secret(tag: &str) -> String {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    format!("{tag}{:016x}", h.finish())
}

fn good() -> &'static SecretString {
    static V: OnceLock<SecretString> = OnceLock::new();
    V.get_or_init(|| SecretString::new(gen_secret("g")))
}

fn bad() -> &'static SecretString {
    static V: OnceLock<SecretString> = OnceLock::new();
    V.get_or_init(|| SecretString::new(gen_secret("b")))
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

struct Inv {
    secret: SecretString,
    expires_at: i64,
    consumed: bool,
}

#[derive(Default)]
struct State {
    invitations: Vec<Inv>,
    principals: HashSet<Vec<u8>>,
    credentials: HashMap<Vec<u8>, Vec<u8>>,
    kinds: Vec<ChangeKind>,
}

#[derive(Default)]
struct Mem(Mutex<State>);

const EXP: i64 = 1_000;

impl Mem {
    fn seeded() -> Self {
        let m = Mem::default();
        m.0.lock().unwrap().invitations.push(Inv {
            secret: SecretString::new(good().expose()),
            expires_at: EXP,
            consumed: false,
        });
        m
    }

    fn counts(&self) -> (usize, usize, usize, bool) {
        let st = self.0.lock().unwrap();
        (
            st.principals.len(),
            st.credentials.len(),
            st.kinds.len(),
            st.invitations[0].consumed,
        )
    }
}

impl InvitationStore for Mem {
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
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.0.lock().unwrap();
        let (r, records) = redemption.into_parts();
        // 全ての条件を確かめてから全てを適用する（原子性の手本）。
        let idx = st
            .invitations
            .iter()
            .position(|i| !i.consumed && i.secret.expose() == r.invitation().secret().expose());
        let res = match idx {
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            Some(i) if now_ms >= st.invitations[i].expires_at => {
                Err(StoreError::Rejected(Rejection::Expired))
            }
            Some(i) => {
                let p = r.principal().as_bytes().to_vec();
                let c = r.first_credential().credential_id().as_bytes().to_vec();
                if st.principals.contains(&p) || st.credentials.contains_key(&c) {
                    Err(StoreError::Rejected(Rejection::AlreadyRegistered))
                } else {
                    st.invitations[i].consumed = true;
                    st.principals.insert(p.clone());
                    st.credentials.insert(c, p);
                    st.kinds.extend(records.iter().map(|x| x.kind()));
                    Ok(())
                }
            }
        };
        std::future::ready(res)
    }
}

fn redemption(secret: &SecretString, p: &[u8], c: &[u8]) -> Recorded<InvitationRedemption> {
    Recorded::new(
        InvitationRedemption::new(
            PresentedInvitation::new(SecretString::new(secret.expose())).unwrap(),
            PrincipalId::new(p.to_vec()).unwrap(),
            CredentialId::new(c.to_vec()).unwrap(),
            WebauthnStateId::new([b"s".as_slice(), c].concat()).unwrap(),
            RegistrationBinding::new(SecretString::new(format!("b{}", secret.expose()))).unwrap(),
        ),
        ChangeKind::PrincipalCreation,
    )
}

fn redeem(s: &Mem, secret: &SecretString, p: &[u8], c: &[u8], now: i64) -> Result<(), StoreError> {
    block_on(s.redeem_invitation(redemption(secret, p, c), now))
}

const CONSUMED: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyConsumed));

#[test]
fn success_creates_all_in_one_operation() {
    let s = Mem::seeded();
    assert_eq!(redeem(&s, good(), b"p1", b"c1", 0), Ok(()));
    assert_eq!(s.counts(), (1, 1, 1, true));
    let st = s.0.lock().unwrap();
    assert_eq!(st.credentials[&b"c1".to_vec()], b"p1".to_vec());
    assert_eq!(st.kinds, vec![ChangeKind::PrincipalCreation]);
}

#[test]
fn second_redemption_is_rejected_and_nothing_changes() {
    let s = Mem::seeded();
    assert_eq!(redeem(&s, good(), b"p1", b"c1", 0), Ok(()));
    assert_eq!(redeem(&s, good(), b"p2", b"c2", 0), CONSUMED);
    assert_eq!(s.counts(), (1, 1, 1, true));
}

#[test]
fn unknown_invitation_is_rejected_uniformly() {
    let s = Mem::seeded();
    assert_eq!(redeem(&s, bad(), b"p1", b"c1", 0), CONSUMED);
    assert_eq!(s.counts(), (0, 0, 0, false));
}

#[test]
fn expiry_boundary_is_exclusive_and_keeps_invitation() {
    let s = Mem::seeded();
    let expired = Err(StoreError::Rejected(Rejection::Expired));
    assert_eq!(redeem(&s, good(), b"p1", b"c1", EXP), expired);
    assert_eq!(redeem(&s, good(), b"p1", b"c1", EXP + 1), expired);
    assert_eq!(s.counts(), (0, 0, 0, false));
    assert_eq!(redeem(&s, good(), b"p1", b"c1", EXP - 1), Ok(()));
}

#[test]
fn credential_collision_keeps_invitation_unconsumed() {
    let s = Mem::seeded();
    s.0.lock()
        .unwrap()
        .credentials
        .insert(b"c1".to_vec(), b"x".to_vec());
    let dup = Err(StoreError::Rejected(Rejection::AlreadyRegistered));
    assert_eq!(redeem(&s, good(), b"p1", b"c1", 0), dup);
    assert_eq!(s.counts(), (0, 1, 0, false));
    assert_eq!(redeem(&s, good(), b"p1", b"c2", 0), Ok(()));
}

#[test]
fn principal_collision_changes_nothing() {
    let s = Mem::seeded();
    s.0.lock().unwrap().principals.insert(b"p1".to_vec());
    let dup = Err(StoreError::Rejected(Rejection::AlreadyRegistered));
    assert_eq!(redeem(&s, good(), b"p1", b"c1", 0), dup);
    assert_eq!(s.counts(), (1, 0, 0, false));
}

#[test]
fn empty_invitation_is_rejected_at_construction() {
    assert!(PresentedInvitation::new(SecretString::new("")).is_none());
}

#[test]
fn first_credential_belongs_to_the_new_principal() {
    let r = redemption(good(), b"p1", b"c1");
    let (r, _) = r.into_parts();
    assert_eq!(r.first_credential().principal(), r.principal());
}

#[test]
fn debug_does_not_print_secret() {
    let r = redemption(good(), b"p1", b"c1").into_parts().0;
    let s = format!("{r:?} {:?} {:#?}", r.invitation(), r);
    assert!(!s.contains(good().expose()), "{s}");
}

fn issuance(expires_at_ms: i64) -> Option<InvitationIssuance> {
    let session = SessionId::new(gen_secret("session")).unwrap();
    let principal = PrincipalId::new(b"admin".to_vec()).unwrap();
    InvitationIssuance::new(
        ActingSessionCondition::new(AuthenticatedSession::new(session, principal), 10),
        PresentedInvitation::new(SecretString::new(good().expose())).unwrap(),
        Contact::new(format!("{}@example.invalid", gen_secret("contact"))).unwrap(),
        expires_at_ms,
    )
}

#[test]
fn issuance_requires_an_expiry_after_the_issue_time() {
    assert!(issuance(9).is_none());
    assert!(issuance(10).is_none());
    assert!(issuance(11).is_some());
}

/// LIFE-8・LIFE-17: 発行の時刻から 7 日ちょうどは作れ、超過と桁あふれは作れない。
#[test]
fn issuance_rejects_an_expiry_beyond_seven_days() {
    let week = 7 * 24 * 60 * 60 * 1_000;
    assert!(issuance(10 + week).is_some());
    assert!(issuance(10 + week + 1).is_none());
    assert!(issuance(i64::MAX).is_none());
    assert!(issuance(i64::MIN).is_none());
}

/// LIFE-10: 役割は指定が無ければ一般で、`with_role` で指定する。
#[test]
fn issuance_role_defaults_to_member() {
    let one = issuance(11).unwrap();
    assert!(one.role() == PrincipalRole::Member);
    assert!(one.with_role(PrincipalRole::Administrator).role() == PrincipalRole::Administrator);
}

#[test]
fn issuance_debug_does_not_print_values() {
    let i = issuance(11).unwrap();
    let s = format!("{i:?} {i:#?}");
    assert!(!s.contains(good().expose()));
    assert!(!s.contains(i.contact().as_str()));
    assert!(!s.contains(i.acting_session().session().expose()));
}

/// 上書きしない保存先の発行は、何も書かず未対応の誤り（HOST-23）。
#[test]
fn default_issue_is_unsupported() {
    let s = Mem::default();
    let got =
        block_on(s.issue_invitation(Recorded::new(issuance(11).unwrap(), ChangeKind::Issuance)));
    assert!(got.is_err());
    assert!(s.0.lock().unwrap().invitations.is_empty());
}

/// 発見的な走査（〔仮想〕）。本人を単独で作る口を契約に置かず、招待の消費は redeem_invitation と再招待の redeem_reinvitation だけ。
#[test]
fn no_standalone_principal_creation_in_contract() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/db_contract");
    let mut invit = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        if path.extension().is_none_or(|x| x != "rs") {
            continue;
        }
        for line in std::fs::read_to_string(&path).unwrap().lines() {
            let t = line.trim_start();
            if t.starts_with("//") {
                continue;
            }
            if let Some(rest) = t.strip_prefix("fn ").or_else(|| t.strip_prefix("pub fn ")) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                assert!(
                    !matches!(
                        name.as_str(),
                        "create_principal"
                            | "register_principal"
                            | "add_principal"
                            | "insert_principal"
                    ),
                    "{name}"
                );
                if name.contains("invit") && name != "invitation" {
                    invit.push(name);
                }
            }
        }
    }
    // TASK-610 2/8・TASK-245 1/8: 再招待の消費と招待の発行（どちらも本人を作らない）と、入力の取り出し口、読み取りだけの照会（#7982）と、再招待の発行とその入力の取り出し口（TASK-263。本人を作らない）が加わる。本人を単独で作る口は上で拒否している。
    assert_eq!(
        invit,
        vec![
            "reinvitation".to_string(),
            "reinvitation".to_string(),
            "redeem_invitation".to_string(),
            "redeem_reinvitation".to_string(),
            "issue_reinvitation".to_string(),
            "issue_invitation".to_string(),
            "find_invitation".to_string(),
            "revoke_invitation".to_string(),
            "list_open_invitations".to_string(),
        ]
    );
}
