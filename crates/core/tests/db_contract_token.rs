//! TASK-594 1/6: refresh の回転の操作が crate の外から実装・呼び出せる（AUDB-17・AUDB-18）。
//!
//! 〔モック〕。契約の形が使えることの確認だけで、AUDB-17・AUDB-18 の充足の根拠にならない。
//! 失敗の注入・連鎖は db-tests の契約の表、変異は `crates/db-tests/tests/mutation/token_m9_m10.rs`。

use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    AuthCodeClientId, ChangeKind, NewRefresh, PresentedRefresh, Recorded, RefreshJti,
    RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, Rejection, StoreError,
    TokenStore,
};
use fandhe_auth_secret::SecretString;

/// SECR-23: 模擬の値は実行時に作り、ソースにリテラルを置かない。
fn gen_secret(tag: &str) -> String {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    format!("{tag}{:016x}", h.finish())
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

/// SECR-10: 試験の入れ物も秘密値を `SecretString` で持つ。`Debug` は実装しない。
struct Row {
    client: AuthCodeClientId,
    secret: SecretString,
    expires_at_ms: i64,
    consumed: bool,
    revoked: bool,
}

#[derive(Default)]
struct State {
    rows: Vec<Row>,
    records: Vec<ChangeKind>,
}

/// 1 つの Mutex を 1 つのトランザクションに見立てる。
#[derive(Default)]
struct Model(Mutex<State>);

/// 試験の発行先。
fn client(name: &str) -> AuthCodeClientId {
    AuthCodeClientId::new(name.as_bytes().to_vec()).unwrap()
}

const OWNER: &str = "owner-client";

impl Model {
    fn seed(&self, value: &str, expires_at_ms: i64) {
        self.0.lock().unwrap().rows.push(Row {
            client: client(OWNER),
            secret: SecretString::new(value.to_owned()),
            expires_at_ms,
            consumed: false,
            revoked: false,
        });
    }

    fn live(&self) -> usize {
        let st = self.0.lock().unwrap();
        st.rows.iter().filter(|r| !r.consumed && !r.revoked).count()
    }

    fn revoked_jtis(&self) -> usize {
        let st = self.0.lock().unwrap();
        st.rows.iter().filter(|r| r.revoked).count()
    }
}

impl TokenStore for Model {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let (rot, recs) = rotation.into_parts();
        let mut st = self.0.lock().unwrap();
        let key = rot.presented().secret().expose();
        let now = rot.now_ms();
        // 発行先でないクライアントには行が無いのと同じに扱う。
        let pos = st
            .rows
            .iter()
            .position(|r| r.secret.expose() == key && r.client == *rot.client());
        let r = match pos.map(|i| (i, &st.rows[i])) {
            Some((_, row)) if row.consumed => {
                for row in st.rows.iter_mut() {
                    row.revoked = true;
                }
                st.records.push(
                    recs.iter()
                        .map(|r| r.kind())
                        .find(|k| *k == ChangeKind::Revocation)
                        .unwrap(),
                );
                Ok(RefreshRotationOutcome::ReuseDetected)
            }
            Some((i, row)) if !row.revoked && now < row.expires_at_ms => {
                st.rows[i].consumed = true;
                let n = rot.next();
                st.rows.push(Row {
                    client: rot.client().clone(),
                    secret: SecretString::new(n.secret().expose().to_owned()),
                    expires_at_ms: n.expires_at_ms(),
                    consumed: false,
                    revoked: false,
                });
                st.records.push(
                    recs.iter()
                        .map(|r| r.kind())
                        .find(|k| *k == ChangeKind::Issuance)
                        .unwrap(),
                );
                Ok(RefreshRotationOutcome::Rotated)
            }
            _ => Err(StoreError::Rejected(Rejection::Expired)),
        };
        std::future::ready(r)
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (rev, recs) = revocation.into_parts();
        let mut st = self.0.lock().unwrap();
        let key = rev.presented().secret().expose();
        let hit = st
            .rows
            .iter()
            .position(|r| r.secret.expose() == key && r.client == *rev.client() && !r.revoked);
        let has_kind = recs.iter().any(|r| r.kind() == ChangeKind::Revocation);
        let r = match hit {
            _ if !has_kind => Err(StoreError::Unknown),
            Some(_) => {
                for row in st.rows.iter_mut() {
                    row.revoked = true;
                }
                st.records.push(ChangeKind::Revocation);
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::Expired)),
        };
        std::future::ready(r)
    }
}

fn revocation(v: &str, at: i64) -> Recorded<RefreshLineageRevocation> {
    let p = PresentedRefresh::new(SecretString::new(v.to_owned())).unwrap();
    let rev = RefreshLineageRevocation::new(p, client(OWNER), at);
    Recorded::new(rev, ChangeKind::Revocation)
}

#[test]
fn lineage_revocation_is_idempotent_and_uniform() {
    let (a, b, c) = (gen_secret("a"), gen_secret("b"), gen_secret("c"));
    let m = Model::default();
    m.seed(&a, 1000);
    block_on(m.rotate_refresh(rotation(&a, &b, 10, 2000))).unwrap();
    // 消費済みの値でも失効させられる。
    assert_eq!(
        block_on(m.revoke_refresh_lineage(revocation(&a, 20))),
        Ok(())
    );
    assert_eq!(m.live(), 0);
    let rej = Err(StoreError::Rejected(Rejection::Expired));
    assert_eq!(block_on(m.revoke_refresh_lineage(revocation(&b, 21))), rej);
    assert_eq!(block_on(m.revoke_refresh_lineage(revocation(&c, 22))), rej);
    assert_eq!(
        m.0.lock().unwrap().records,
        vec![ChangeKind::Issuance, ChangeKind::Revocation]
    );
    assert_eq!(
        block_on(m.rotate_refresh(rotation(&b, &c, 30, 2000))),
        Err(StoreError::Rejected(Rejection::Expired))
    );
}

#[test]
fn lineage_revocation_needs_revocation_kind_and_hides_value() {
    let a = gen_secret("a");
    let m = Model::default();
    m.seed(&a, 1000);
    let p = PresentedRefresh::new(SecretString::new(a.clone())).unwrap();
    let rev = RefreshLineageRevocation::new(p, client(OWNER), 5);
    assert_eq!(rev.at_ms(), 5);
    assert_eq!(rev.client(), &client(OWNER));
    assert!(!format!("{rev:?}").contains(&a));
    let bad = Recorded::new(rev, ChangeKind::Issuance);
    assert_eq!(
        block_on(m.revoke_refresh_lineage(bad)),
        Err(StoreError::Unknown)
    );
    assert_eq!(m.live(), 1);
}

fn rotation(old: &str, new: &str, now: i64, exp: i64) -> Recorded<RefreshRotation> {
    rotation_as(OWNER, old, new, now, exp)
}

fn rotation_as(by: &str, old: &str, new: &str, now: i64, exp: i64) -> Recorded<RefreshRotation> {
    let rot = RefreshRotation::new(
        PresentedRefresh::new(SecretString::new(old.to_owned())).unwrap(),
        client(by),
        NewRefresh::new(
            RefreshJti::new(b"n".to_vec()).unwrap(),
            SecretString::new(new.to_owned()),
            exp,
        )
        .unwrap(),
        now,
    )
    .unwrap();
    Recorded::new(rot, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

#[test]
fn rotate_consumes_old_and_issues_new() {
    let (a, b) = (gen_secret("a"), gen_secret("b"));
    let m = Model::default();
    m.seed(&a, 1000);
    let r = block_on(m.rotate_refresh(rotation(&a, &b, 10, 2000)));
    assert_eq!(r, Ok(RefreshRotationOutcome::Rotated));
    assert_eq!(m.live(), 1);
    assert_eq!(m.0.lock().unwrap().records, vec![ChangeKind::Issuance]);
}

#[test]
fn presenting_consumed_value_revokes_lineage() {
    let (a, b, c) = (gen_secret("a"), gen_secret("b"), gen_secret("c"));
    let m = Model::default();
    m.seed(&a, 1000);
    block_on(m.rotate_refresh(rotation(&a, &b, 10, 2000))).unwrap();
    let r = block_on(m.rotate_refresh(rotation(&a, &c, 20, 2000)));
    assert_eq!(r, Ok(RefreshRotationOutcome::ReuseDetected));
    assert_eq!(m.live(), 0);
    assert_eq!(m.revoked_jtis(), 2);
    assert_eq!(
        m.0.lock().unwrap().records,
        vec![ChangeKind::Issuance, ChangeKind::Revocation]
    );
    // 最新の値での回転も拒否になる。
    let d = gen_secret("d");
    let r = block_on(m.rotate_refresh(rotation(&b, &d, 30, 2000)));
    assert_eq!(r, Err(StoreError::Rejected(Rejection::Expired)));
}

#[test]
fn other_client_is_rejected_and_changes_nothing() {
    let (a, b, c) = (gen_secret("a"), gen_secret("b"), gen_secret("c"));
    let m = Model::default();
    m.seed(&a, 1000);
    let rej = Err(StoreError::Rejected(Rejection::Expired));
    let other = |old: &str, new: &str| rotation_as("other-client", old, new, 10, 2000);
    assert_eq!(block_on(m.rotate_refresh(other(&a, &b))), rej);
    block_on(m.rotate_refresh(rotation(&a, &b, 20, 2000))).unwrap();
    // 消費済みの値でも再利用にしない。
    assert_eq!(block_on(m.rotate_refresh(other(&a, &c))), rej);
    let p = PresentedRefresh::new(SecretString::new(b.clone())).unwrap();
    let rev = RefreshLineageRevocation::new(p, client("other-client"), 30);
    assert_eq!(
        block_on(m.revoke_refresh_lineage(Recorded::new(rev, ChangeKind::Revocation))),
        Err(StoreError::Rejected(Rejection::Expired))
    );
    assert_eq!(m.live(), 1);
    assert_eq!(m.0.lock().unwrap().records, vec![ChangeKind::Issuance]);
}

#[test]
fn unknown_and_expiry_boundary_reject_uniformly() {
    let (a, b) = (gen_secret("a"), gen_secret("b"));
    let m = Model::default();
    m.seed(&a, 100);
    let rej = Err(StoreError::Rejected(Rejection::Expired));
    assert_eq!(block_on(m.rotate_refresh(rotation(&b, &a, 10, 2000))), rej);
    assert_eq!(block_on(m.rotate_refresh(rotation(&a, &b, 100, 2000))), rej);
    assert_eq!(block_on(m.rotate_refresh(rotation(&a, &b, 101, 2000))), rej);
    assert_eq!(m.live(), 1);
    assert!(m.0.lock().unwrap().records.is_empty());
    assert_eq!(
        block_on(m.rotate_refresh(rotation(&a, &b, 99, 2000))),
        Ok(RefreshRotationOutcome::Rotated)
    );
}

#[test]
fn constructors_reject_empty_and_expired_issuance() {
    let s = || SecretString::new(gen_secret("s"));
    assert!(RefreshJti::new(Vec::new()).is_none());
    assert!(PresentedRefresh::new(SecretString::new(String::new())).is_none());
    let jti = || RefreshJti::new(b"j".to_vec()).unwrap();
    assert!(NewRefresh::new(jti(), SecretString::new(String::new()), 10).is_none());
    let p = PresentedRefresh::new(s()).unwrap();
    let n = NewRefresh::new(jti(), s(), 100).unwrap();
    assert!(RefreshRotation::new(p, client(OWNER), n, 100).is_none());
}

#[test]
fn debug_output_hides_values() {
    let v = gen_secret("v");
    let p = PresentedRefresh::new(SecretString::new(v.clone())).unwrap();
    let n = NewRefresh::new(
        RefreshJti::new(b"jti-bytes".to_vec()).unwrap(),
        SecretString::new(v.clone()),
        10,
    )
    .unwrap();
    let j = format!("{:?}", n.jti());
    let rot = RefreshRotation::new(p, client("client-id-bytes"), n, 1).unwrap();
    assert_eq!(format!("{:?}", rot.client()), "AuthCodeClientId(..)");
    let out = format!("{rot:?}{:?}{:?}{j}", rot.presented(), rot.next());
    assert!(!out.contains(&v));
    assert!(!out.contains("jti-bytes"));
    assert!(!out.contains("client-id-bytes"));
    // jti は Vec<u8> なので、漏れれば数値の配列で出る。固定の文字列との一致で確かめる。
    assert_eq!(j, "RefreshJti(..)");
}
