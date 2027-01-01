//! TASK-610 2/8: 再招待の消費が、既存の本人の ID を変えずに 1 操作で実装・呼び出せる（AUDB-49・LIFE-5）。
//!
//! 〔モック〕のメモリの参照モデル。契約の形が使えることの確認だけで、AUDB-49 の充足の根拠にならない（ACPT-7）。
//! 実 DB の確認は #841、PG の実装は #839。

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId, InvitationRedemption,
    InvitationStore, PresentedReinvitation, PrincipalId, Recorded, ReinvitationIssuance,
    ReinvitationRedemption, Rejection, SessionId, StoreError,
};
use fandhe_auth_secret::SecretString;

/// SECR-23: 模擬の秘密値は実行時に作り、ソースにリテラルを置かない。
fn gen_secret(tag: &str) -> String {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    format!("{tag}{:016x}", h.finish())
}

/// 再招待の値の形（43 文字の base64url）の値を実行時に作る。
fn gen_reinvitation(tag: &str) -> String {
    let long = format!("{}{}{}", gen_secret(tag), gen_secret(tag), gen_secret(tag));
    long[..43].to_owned()
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

const EXP: i64 = 1_000;

struct Re {
    secret: SecretString,
    owner: Option<Vec<u8>>,
    expires_at: i64,
    consumed: bool,
}

#[derive(Default)]
struct State {
    reinvitations: Vec<Re>,
    principals: HashSet<Vec<u8>>,
    credentials: HashMap<Vec<u8>, Vec<u8>>,
    kinds: Vec<ChangeKind>,
}

#[derive(Default)]
struct Mem(Mutex<State>);

impl Mem {
    /// 既存の本人 `[1]` に結び付いた再招待を 1 件持つ。値は実行ごとに変わる。
    fn seeded(value: &str, owner: Option<u8>) -> Self {
        let m = Mem::default();
        {
            let mut st = m.0.lock().unwrap();
            st.principals.insert(vec![1]);
            st.reinvitations.push(Re {
                secret: SecretString::new(value),
                owner: owner.map(|o| vec![o]),
                expires_at: EXP,
                consumed: false,
            });
        }
        m
    }

    fn snapshot(&self) -> (usize, usize, usize, bool) {
        let st = self.0.lock().unwrap();
        (
            st.principals.len(),
            st.credentials.len(),
            st.kinds.len(),
            st.reinvitations[0].consumed,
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
    fn redeem_invitation(
        &self,
        _: Recorded<InvitationRedemption>,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn redeem_reinvitation(
        &self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<PrincipalId, StoreError>> + Send {
        let mut st = self.0.lock().unwrap();
        let (r, records) = redemption.into_parts();
        let idx = st.reinvitations.iter().position(|i| {
            !i.consumed
                && i.secret.expose() == r.reinvitation().secret().expose()
                && i.owner.as_ref().is_some_and(|o| st.principals.contains(o))
        });
        let res = match idx {
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            Some(i) if now_ms >= st.reinvitations[i].expires_at => {
                Err(StoreError::Rejected(Rejection::Expired))
            }
            Some(_) if st.credentials.contains_key(r.new_credential().as_bytes()) => {
                Err(StoreError::Rejected(Rejection::AlreadyRegistered))
            }
            Some(i) => {
                let owner = st.reinvitations[i].owner.clone().unwrap();
                st.reinvitations[i].consumed = true;
                st.credentials
                    .insert(r.new_credential().as_bytes().to_vec(), owner.clone());
                st.kinds.extend(records.iter().map(|c| c.kind()));
                Ok(PrincipalId::new(owner).unwrap())
            }
        };
        std::future::ready(res)
    }
}

fn redemption(value: &str, cred: u8) -> Recorded<ReinvitationRedemption> {
    Recorded::new(
        ReinvitationRedemption::new(
            PresentedReinvitation::new(SecretString::new(value)).unwrap(),
            CredentialId::new(vec![cred]).unwrap(),
        ),
        ChangeKind::FirstPasskeyGrantConsumption,
    )
}

/// AUDB-49・LIFE-5: 本人 ID は変わらず、本人は増えない。新しい credential の持ち主は既存の本人。
#[test]
fn success_keeps_principal_id() {
    let v = gen_reinvitation("r");
    let m = Mem::seeded(&v, Some(1));
    let got = block_on(m.redeem_reinvitation(redemption(&v, 9), 0)).unwrap();
    assert_eq!(got.as_bytes(), &[1]);
    let st = m.0.lock().unwrap();
    assert_eq!(st.principals.len(), 1);
    assert_eq!(st.credentials.get(&vec![9]), Some(&vec![1]));
    assert!(st.reinvitations[0].consumed);
}

/// 2 回目と、無い値・結び付いた本人が無い値は同じ拒否で、状態を変えない（THRT-25）。
#[test]
fn replay_and_unknown_are_uniform() {
    let v = gen_reinvitation("r");
    let m = Mem::seeded(&v, Some(1));
    block_on(m.redeem_reinvitation(redemption(&v, 9), 0)).unwrap();
    let after = m.snapshot();
    let again = block_on(m.redeem_reinvitation(redemption(&v, 8), 0));
    assert!(matches!(
        again,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    ));
    let other = gen_reinvitation("x");
    let none = block_on(m.redeem_reinvitation(redemption(&other, 7), 0));
    assert!(matches!(
        none,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    ));
    assert_eq!(m.snapshot(), after);

    let orphan = Mem::seeded(&v, None);
    let r = block_on(orphan.redeem_reinvitation(redemption(&v, 9), 0));
    assert!(matches!(
        r,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    ));
}

/// AUDB-16: ちょうどの時刻も期限切れ。1 ミリ秒前は成功。拒否は状態を変えない。
#[test]
fn expiry_boundary() {
    let v = gen_reinvitation("r");
    for now in [EXP, EXP + 1] {
        let m = Mem::seeded(&v, Some(1));
        let before = m.snapshot();
        let r = block_on(m.redeem_reinvitation(redemption(&v, 9), now));
        assert!(matches!(r, Err(StoreError::Rejected(Rejection::Expired))));
        assert_eq!(m.snapshot(), before);
    }
    let m = Mem::seeded(&v, Some(1));
    assert!(block_on(m.redeem_reinvitation(redemption(&v, 9), EXP - 1)).is_ok());
}

/// AUDB-8・AUDB-30: credential ID の衝突は拒否で、再招待は未消費のまま残る。
#[test]
fn credential_collision_leaves_reinvitation_unconsumed() {
    let v = gen_reinvitation("r");
    let m = Mem::seeded(&v, Some(1));
    m.0.lock().unwrap().credentials.insert(vec![9], vec![1]);
    let before = m.snapshot();
    let r = block_on(m.redeem_reinvitation(redemption(&v, 9), 0));
    assert!(matches!(
        r,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    ));
    assert_eq!(m.snapshot(), before);
    assert!(!before.3);
}

/// 同じ再招待を続けて出しても成功はちょうど 1 件（参照モデルの Mutex の範囲。実 DB は #841）。
#[test]
fn exactly_one_success() {
    let v = gen_reinvitation("r");
    let m = Mem::seeded(&v, Some(1));
    let ok = (0..5u8)
        .filter(|i| block_on(m.redeem_reinvitation(redemption(&v, 10 + i), 0)).is_ok())
        .count();
    assert_eq!(ok, 1);
}

/// SECR-11・SECR-23: `Debug` に値が出ない。
#[test]
fn debug_is_redacted() {
    let v = gen_reinvitation("r");
    let p = PresentedReinvitation::new(SecretString::new(&v)).unwrap();
    assert!(!format!("{p:?}").contains(&v));
    let r = ReinvitationRedemption::new(p, CredentialId::new(vec![1]).unwrap());
    assert!(!format!("{r:?}").contains(&v));
}

/// #8333: 43 文字の base64url でない値は、保存先に渡す型を作れない。
#[test]
fn wrong_shape_is_refused_by_the_type() {
    let valid = gen_reinvitation("r");
    assert!(PresentedReinvitation::new(SecretString::new(&valid)).is_some());
    let mut bad = vec![String::new(), valid[..42].to_owned(), format!("{valid}A")];
    bad.extend(['+', '/', '=', ' '].map(|c| format!("{}{c}", &valid[..42])));
    // 長さが 43 バイトでも、ASCII の外の字は拒む。
    bad.push(format!("{}\u{3042}", &valid[..40]));
    for value in bad {
        assert!(PresentedReinvitation::new(SecretString::new(value)).is_none());
    }
}

const DAY_MS: i64 = 24 * 60 * 60 * 1_000;

fn issuance(by: u8, target: u8, at_ms: i64) -> Option<ReinvitationIssuance> {
    let acting = ActingSessionCondition::new(
        AuthenticatedSession::new(
            SessionId::new(gen_secret("s")).unwrap(),
            PrincipalId::new(vec![by]).unwrap(),
        ),
        at_ms,
    );
    ReinvitationIssuance::new(
        acting,
        PrincipalId::new(vec![target]).unwrap(),
        PresentedReinvitation::new(SecretString::new(gen_reinvitation("r"))).unwrap(),
    )
}

/// LIFE-17・LIFE-40: 期限は発行から 24 時間。自分あてと、期限が表せない時刻は作れない。
#[test]
fn issuance_expiry_and_self_target() {
    let one = issuance(2, 1, 5).unwrap();
    assert_eq!(one.expires_at_ms(), 5 + DAY_MS);
    assert!(one.target() == &PrincipalId::new(vec![1]).unwrap());
    assert!(issuance(1, 1, 5).is_none());
    assert!(issuance(2, 1, i64::MAX - DAY_MS).is_some());
    assert!(issuance(2, 1, i64::MAX - DAY_MS + 1).is_none());
}

/// SECR-11・SECR-23: 発行の入力の `Debug` は固定の文字列。
#[test]
fn issuance_debug_is_redacted() {
    let one = issuance(2, 1, 5).unwrap();
    assert_eq!(format!("{one:?}"), "ReinvitationIssuance(<redacted>)");
}

/// 上書きしない保存先の再招待の発行は、何も書かず未対応の誤り（HOST-23）。
#[test]
fn default_reinvitation_issue_is_unsupported() {
    let m = Mem::seeded(&gen_reinvitation("r"), Some(1));
    let before = m.snapshot();
    let got = block_on(m.issue_reinvitation(Recorded::new(
        issuance(2, 1, 5).unwrap(),
        ChangeKind::AdministratorReinvitationIssuance,
    )));
    assert!(matches!(got, Err(StoreError::Unknown)));
    assert_eq!(m.snapshot(), before);
}
