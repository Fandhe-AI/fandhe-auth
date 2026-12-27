//! TASK-610 4/8: 登録の冪等の記録の書き込みと照合の口の形が使える（AUDB-49・LIFE-11・THRT-25）。
//!
//! 〔モック〕のメモリの参照モデル。AUDB-49 の充足の根拠にならない（ACPT-7）。PG の実装は #839。

use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialId, InvitationRedemption, InvitationStore, PresentedInvitation,
    PrincipalId, Recorded, RegistrationAttempt, RegistrationBinding, RegistrationReplay,
    ReinvitationRedemption, Rejection, StoreError, WebauthnStateId,
};
use fandhe_auth_secret::SecretString;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

/// SECR-23: 模擬の秘密値は実行時に作る。
fn gen_val(tag: &str) -> String {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    format!("{tag}{:016x}", h.finish())
}

struct Row {
    state: Vec<u8>,
    invitation: SecretString,
    principal: Vec<u8>,
    credential: Vec<u8>,
    binding: SecretString,
}

struct Mem {
    principals: Vec<Vec<u8>>,
    rows: Mutex<Vec<Row>>,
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
    /// AUDB-53: 消費と同じ単位で冪等の記録も書く（このモデルは消費・本人・連絡先・role を持たない）。
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _records) = redemption.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let res = if rows.iter().any(|x| x.state == r.state().as_bytes()) {
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        } else {
            rows.push(Row {
                state: r.state().as_bytes().to_vec(),
                invitation: SecretString::new(r.invitation().secret().expose().to_owned()),
                principal: r.principal().as_bytes().to_vec(),
                credential: r.first_credential().credential_id().as_bytes().to_vec(),
                binding: SecretString::new(r.binding().secret().expose().to_owned()),
            });
            Ok(())
        };
        std::future::ready(res)
    }

    fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> impl Future<Output = Result<PrincipalId, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn record_registration_attempt(
        &self,
        attempt: Recorded<RegistrationAttempt>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (a, _records) = attempt.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let res = if !self.principals.contains(&a.principal().as_bytes().to_vec()) {
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        } else if rows.iter().any(|r| r.state == a.state().as_bytes()) {
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        } else {
            rows.push(Row {
                state: a.state().as_bytes().to_vec(),
                invitation: SecretString::new(a.invitation().secret().expose().to_owned()),
                principal: a.principal().as_bytes().to_vec(),
                credential: a.credential().as_bytes().to_vec(),
                binding: SecretString::new(a.binding().secret().expose().to_owned()),
            });
            Ok(())
        };
        std::future::ready(res)
    }

    fn match_registration_attempt(
        &self,
        replay: &RegistrationReplay,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        let rows = self.rows.lock().unwrap();
        let found = rows.iter().find(|r| {
            r.state == replay.state().as_bytes()
                && r.invitation.expose() == replay.invitation().secret().expose()
                && r.credential == replay.credential().as_bytes()
                && r.binding.expose() == replay.binding().secret().expose()
        });
        std::future::ready(Ok(found.and_then(|r| PrincipalId::new(r.principal.clone()))))
    }
}

struct Vals {
    inv: SecretString,
    bind: SecretString,
}

fn vals() -> Vals {
    Vals {
        inv: SecretString::new(gen_val("i")),
        bind: SecretString::new(gen_val("b")),
    }
}

fn sid(b: u8) -> WebauthnStateId {
    WebauthnStateId::new(vec![b]).unwrap()
}

fn attempt(state: u8, principal: u8, v: &Vals) -> Recorded<RegistrationAttempt> {
    Recorded::new(
        RegistrationAttempt::new(
            sid(state),
            PresentedInvitation::new(SecretString::new(v.inv.expose().to_owned())).unwrap(),
            PrincipalId::new(vec![principal]).unwrap(),
            CredentialId::new(vec![9]).unwrap(),
            RegistrationBinding::new(SecretString::new(v.bind.expose().to_owned())).unwrap(),
            0,
        ),
        ChangeKind::Issuance,
    )
}

fn replay(state: u8, cred: u8, inv: &str, bind: &str) -> RegistrationReplay {
    RegistrationReplay::new(
        sid(state),
        PresentedInvitation::new(SecretString::new(inv.to_owned())).unwrap(),
        CredentialId::new(vec![cred]).unwrap(),
        RegistrationBinding::new(SecretString::new(bind.to_owned())).unwrap(),
    )
}

fn store() -> Mem {
    Mem {
        principals: vec![vec![1], vec![2]],
        rows: Mutex::new(Vec::new()),
    }
}

/// LIFE-11: 同じ `state` の 2 回目は上書きせず拒否し、本人が無ければ行を作らない。
#[test]
fn record_once_and_reject_overwrite_and_unknown_principal() {
    let m = store();
    let v = vals();
    assert!(block_on(m.record_registration_attempt(attempt(1, 1, &v))).is_ok());
    let again = block_on(m.record_registration_attempt(attempt(1, 2, &v)));
    assert!(matches!(
        again,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    ));
    assert_eq!(m.rows.lock().unwrap()[0].principal, vec![1]);
    let none = block_on(m.record_registration_attempt(attempt(2, 9, &v)));
    assert!(none.is_err());
    assert_eq!(m.rows.lock().unwrap().len(), 1);
}

/// LIFE-11・THRT-25: 全て一致したときだけ同じ本人を返し、一部の不一致と記録なしは区別できない。
#[test]
fn match_requires_all_fields_and_hides_which_one_differs() {
    let m = store();
    let v = vals();
    block_on(m.record_registration_attempt(attempt(1, 1, &v))).unwrap();
    let same =
        block_on(m.match_registration_attempt(&replay(1, 9, v.inv.expose(), v.bind.expose())))
            .unwrap()
            .unwrap();
    assert_eq!(same.as_bytes(), &[1]);
    let other = gen_val("x");
    let misses = [
        replay(1, 9, &other, v.bind.expose()),
        replay(1, 8, v.inv.expose(), v.bind.expose()),
        replay(1, 9, v.inv.expose(), &other),
        replay(2, 9, v.inv.expose(), v.bind.expose()),
    ];
    for r in &misses {
        assert!(matches!(
            block_on(m.match_registration_attempt(r)),
            Ok(None)
        ));
    }
}

/// SECR-11・SECR-13: `Debug` に招待と結び付けの値が出ない。
#[test]
fn debug_hides_secret_parts() {
    let v = vals();
    let a = attempt(1, 1, &v).into_parts().0;
    let r = replay(1, 9, v.inv.expose(), v.bind.expose());
    let out = format!("{a:?} {r:?} {:?}", a.binding());
    assert!(!out.contains(v.inv.expose()) && !out.contains(v.bind.expose()));
}

/// 空の結び付けは作れない。
#[test]
fn empty_binding_is_rejected_at_construction() {
    assert!(RegistrationBinding::new(SecretString::new("")).is_none());
}

/// AUDB-53・LIFE-11: 招待の消費が同じ単位で冪等の記録を書き、再送の照合が同じ本人を返す。別の結び付けでは `None`。
#[test]
fn redeem_invitation_writes_the_idempotency_record() {
    let m = store();
    let v = vals();
    let redemption = Recorded::new(
        InvitationRedemption::new(
            PresentedInvitation::new(SecretString::new(v.inv.expose().to_owned())).unwrap(),
            PrincipalId::new(vec![7]).unwrap(),
            CredentialId::new(vec![9]).unwrap(),
            sid(5),
            RegistrationBinding::new(SecretString::new(v.bind.expose().to_owned())).unwrap(),
        ),
        ChangeKind::PrincipalCreation,
    );
    block_on(m.redeem_invitation(redemption, 0)).unwrap();
    let same =
        block_on(m.match_registration_attempt(&replay(5, 9, v.inv.expose(), v.bind.expose())))
            .unwrap()
            .unwrap();
    assert_eq!(same.as_bytes(), &[7]);
    let other = gen_val("x");
    assert!(matches!(
        block_on(m.match_registration_attempt(&replay(5, 9, v.inv.expose(), &other))),
        Ok(None)
    ));
}
