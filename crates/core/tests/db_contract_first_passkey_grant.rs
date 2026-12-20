//! TASK-796 2/6: 最初の passkey の登録の許可の契約の形が crate の外から使える（`AUDB-79`・`IDLK-22`・`IDLK-23`・`AUDB-1`。〔モック〕）。
//!
//! 既定の実装が fail-closed であることと、試験の中だけの逐次の参照モデルで型と操作が使えることを確かめる。
//! 原子性・同時実行は確かめない（メモリの合格はプロセスをまたぐ原子性の証拠にならない。`LIB-6`。5/6 の範囲）。
//! `AUDB-79` を満たした根拠にならない（`ACPT-7`・`CG-2`）。

use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialEnrollment, CredentialId, EnrollmentStore, ExternalIdentityKey,
    FirstPasskeyGrantId, FirstPasskeyGrantRedemption, FirstPasskeyGrantRoute, NewCredential,
    NewFirstPasskeyGrant, PendingFirstPasskeyGrant, PrincipalId, Recorded, Rejection, SessionId,
    StoreError,
};
use fandhe_auth_core::external_assertion::{AssertionIssuer, ConnectionId, ExternalSubject};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("参照モデルは常に即時に完了する"),
    }
}

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b]).unwrap()
}
fn gid(b: u8) -> FirstPasskeyGrantId {
    FirstPasskeyGrantId::new(vec![b]).unwrap()
}
fn key(s: &str) -> ExternalIdentityKey {
    ExternalIdentityKey::new(
        ConnectionId::new("c").unwrap(),
        AssertionIssuer::new("https://issuer.example").unwrap(),
        ExternalSubject::new(s).unwrap(),
    )
}
fn sid(s: &str) -> SessionId {
    SessionId::new(s).unwrap()
}
fn new_grant(p: u8, g: u8, s: &str, exp: i64) -> Recorded<NewFirstPasskeyGrant> {
    Recorded::new(
        NewFirstPasskeyGrant::new(gid(g), pid(p), key("u"), sid(s), exp),
        ChangeKind::FirstPasskeyGrantIssuance,
    )
}
fn redemption(p: u8, g: u8, s: &str) -> Recorded<FirstPasskeyGrantRedemption> {
    let cred = NewCredential::new(pid(p), CredentialId::new(vec![9]).unwrap());
    Recorded::new(
        FirstPasskeyGrantRedemption::new(gid(g), key("u"), sid(s), cred),
        ChangeKind::FirstPasskeyGrantConsumption,
    )
}

/// 読み取りだけを実装した型。許可の 3 操作は既定の実装になる。
struct ReadOnly;
impl EnrollmentStore for ReadOnly {
    fn credential_enrollment(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send {
        std::future::ready(Ok(Some(CredentialEnrollment::NotEnrolled)))
    }
}

#[test]
fn defaults_are_fail_closed_and_never_ok() {
    let s = ReadOnly;
    let a = block_on(s.issue_first_passkey_grant(new_grant(1, 1, "s", 100)));
    let b = block_on(s.consume_first_passkey_grant(redemption(1, 1, "s"), 50));
    let c = block_on(s.find_pending_first_passkey_grant(&pid(1), &sid("s"), 50));
    assert_eq!(a, Err(StoreError::Unknown));
    assert_eq!(b, Err(StoreError::Unknown));
    assert!(matches!(c, Err(StoreError::Unknown)));
    assert!(!a.is_ok() && !b.is_ok() && c.is_err());
}

struct Row {
    id: FirstPasskeyGrantId,
    principal: PrincipalId,
    sid: SessionId,
    expires_at_ms: i64,
    spent: bool,
}

/// 3 操作を上書きする逐次の参照モデル。型と操作が外の crate から使えることだけを見る。
#[derive(Default)]
struct Model {
    rows: Mutex<Vec<Row>>,
}
impl EnrollmentStore for Model {
    fn credential_enrollment(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send {
        std::future::ready(Ok(Some(CredentialEnrollment::NotEnrolled)))
    }
    fn issue_first_passkey_grant(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (g, recs) = grant.into_parts();
        assert_eq!(recs[0].kind(), ChangeKind::FirstPasskeyGrantIssuance);
        let mut rows = self.rows.lock().unwrap();
        for r in rows.iter_mut().filter(|r| &r.principal == g.principal()) {
            r.spent = true;
        }
        rows.push(Row {
            id: g.id().clone(),
            principal: g.principal().clone(),
            sid: g.sid().clone(),
            expires_at_ms: g.expires_at_ms(),
            spent: false,
        });
        std::future::ready(Ok(()))
    }
    fn consume_first_passkey_grant(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = redemption.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let out = match rows.iter_mut().find(|x| &x.id == r.id()) {
            Some(x)
                if !x.spent
                    && &x.principal == r.principal()
                    && x.sid.expose() == r.sid().expose()
                    && now_ms < x.expires_at_ms =>
            {
                x.spent = true;
                Ok(())
            }
            // THRT-25: 結び付きが一致して期限切れのときだけ Expired。不一致は一様に AlreadyConsumed。
            Some(x)
                if !x.spent
                    && &x.principal == r.principal()
                    && x.sid.expose() == r.sid().expose()
                    && now_ms >= x.expires_at_ms =>
            {
                Err(StoreError::Rejected(Rejection::Expired))
            }
            _ => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        };
        std::future::ready(out)
    }
    fn find_pending_first_passkey_grant(
        &self,
        principal: &PrincipalId,
        s: &SessionId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<PendingFirstPasskeyGrant>, StoreError>> + Send {
        let rows = self.rows.lock().unwrap();
        let found = rows
            .iter()
            .find(|x| {
                !x.spent
                    && &x.principal == principal
                    && x.sid.expose() == s.expose()
                    && now_ms < x.expires_at_ms
            })
            .map(|x| {
                PendingFirstPasskeyGrant::new(
                    x.id.clone(),
                    x.expires_at_ms,
                    FirstPasskeyGrantRoute::Reissue,
                )
            });
        std::future::ready(Ok(found))
    }
}

#[test]
fn model_issue_find_consume_roundtrip() {
    let m = Model::default();
    block_on(m.issue_first_passkey_grant(new_grant(1, 1, "s", 100))).unwrap();
    let p = block_on(m.find_pending_first_passkey_grant(&pid(1), &sid("s"), 99))
        .unwrap()
        .expect("pending");
    assert_eq!(p.id(), &gid(1));
    assert_eq!(p.route(), FirstPasskeyGrantRoute::Reissue);
    // 他の本人・別の sid・期限ちょうどは存在を区別せず None。
    assert!(
        block_on(m.find_pending_first_passkey_grant(&pid(2), &sid("s"), 99))
            .unwrap()
            .is_none()
    );
    assert!(
        block_on(m.find_pending_first_passkey_grant(&pid(1), &sid("x"), 99))
            .unwrap()
            .is_none()
    );
    assert!(
        block_on(m.find_pending_first_passkey_grant(&pid(1), &sid("s"), 100))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        block_on(m.consume_first_passkey_grant(redemption(1, 1, "s"), 100)),
        Err(StoreError::Rejected(Rejection::Expired))
    );
    block_on(m.consume_first_passkey_grant(redemption(1, 1, "s"), 99)).unwrap();
    assert_eq!(
        block_on(m.consume_first_passkey_grant(redemption(1, 1, "s"), 99)),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
}

#[test]
fn expired_with_mismatched_binding_is_not_distinguished() {
    let m = Model::default();
    block_on(m.issue_first_passkey_grant(new_grant(1, 1, "s", 100))).unwrap();
    // 期限切れでも本人・sid が不一致なら Expired でなく AlreadyConsumed（THRT-25）。
    assert_eq!(
        block_on(m.consume_first_passkey_grant(redemption(2, 1, "s"), 100)),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(
        block_on(m.consume_first_passkey_grant(redemption(1, 1, "x"), 100)),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
}

#[test]
fn reissue_leaves_one_valid_grant() {
    let m = Model::default();
    block_on(m.issue_first_passkey_grant(new_grant(1, 1, "s1", 100))).unwrap();
    block_on(m.issue_first_passkey_grant(new_grant(1, 2, "s2", 100))).unwrap();
    assert_eq!(
        block_on(m.consume_first_passkey_grant(redemption(1, 1, "s1"), 1)),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    block_on(m.consume_first_passkey_grant(redemption(1, 2, "s2"), 1)).unwrap();
}
