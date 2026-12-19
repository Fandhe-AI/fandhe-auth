//! TASK-751 4/8: 連結の一意性の契約の形が crate の外から使える（`IDLK-2`・`IDLK-3`・`AUDB-74`。〔モック〕）。
//!
//! 試験の中だけの逐次の参照モデルで、doc の契約の分岐を 1 回ずつ確かめる。メモリ実装（5/8）・同時の試験（5/8）・
//! 契約テスト（7/8）の代わりではなく、`IDLK-2` を満たした根拠にならない（`ACPT-7`）。

use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ChangeKind, ExternalIdentityKey, ExternalIdentityLink, IdentityLinkOutcome, IdentityLinkStore,
    LinkedIdentitySummary, PrincipalId, Recorded, Rejection, StoreError, StoredIdentityLink,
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

#[derive(Default)]
struct Model {
    rows: Mutex<Vec<(PrincipalId, ExternalIdentityKey)>>,
    records: Mutex<usize>,
}

impl IdentityLinkStore for Model {
    fn link_external_identity(
        &self,
        link: Recorded<ExternalIdentityLink>,
    ) -> impl Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send {
        let (link, recs) = link.into_parts();
        assert_eq!(recs[0].kind(), ChangeKind::Link);
        let mut rows = self.rows.lock().unwrap();
        let r = if let Some((p, _)) = rows.iter().find(|(_, k)| k == link.key()) {
            if p == link.principal() {
                Ok(IdentityLinkOutcome::Unchanged)
            } else {
                Err(StoreError::Rejected(Rejection::AlreadyLinked))
            }
        } else if rows.iter().any(|(p, k)| {
            p == link.principal()
                && k.connection_id().as_str() == link.key().connection_id().as_str()
        }) {
            Err(StoreError::Rejected(Rejection::AlreadyLinked))
        } else {
            rows.push((link.principal().clone(), link.key().clone()));
            *self.records.lock().unwrap() += recs.len();
            Ok(IdentityLinkOutcome::Linked)
        };
        std::future::ready(r)
    }

    fn find_linked_principal(
        &self,
        key: &ExternalIdentityKey,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        let r = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .find(|(_, k)| k == key)
            .map(|(p, _)| p.clone());
        std::future::ready(Ok(r))
    }

    fn list_external_identities(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send {
        let r = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == principal)
            .map(|(_, k)| k.clone())
            .collect();
        std::future::ready(Ok(r))
    }

    fn list_linked_identity_summaries(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<LinkedIdentitySummary>, StoreError>> + Send {
        let r = self
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == principal)
            .map(|(_, k)| LinkedIdentitySummary::new(k.connection_id().clone()))
            .collect();
        std::future::ready(Ok(r))
    }
}

fn key(c: &str, i: &str, s: &str) -> ExternalIdentityKey {
    ExternalIdentityKey::new(
        ConnectionId::new(c).unwrap(),
        AssertionIssuer::new(i).unwrap(),
        ExternalSubject::new(s).unwrap(),
    )
}

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b]).unwrap()
}

fn link(m: &Model, p: u8, k: ExternalIdentityKey) -> Result<IdentityLinkOutcome, StoreError> {
    block_on(m.link_external_identity(Recorded::new(
        ExternalIdentityLink::new(pid(p), k),
        ChangeKind::Link,
    )))
}

const ALREADY: Result<IdentityLinkOutcome, StoreError> =
    Err(StoreError::Rejected(Rejection::AlreadyLinked));

#[test]
fn model_is_send_sync() {
    fn assert_ss<T: Send + Sync>() {}
    assert_ss::<Model>();
}

#[test]
fn contract_branches_follow_the_documented_rules() {
    let m = Model::default();
    assert_eq!(
        link(&m, 1, key("c", "i", "s")),
        Ok(IdentityLinkOutcome::Linked)
    );
    // 別の本人の同じ鍵は拒否。付け替えない
    assert_eq!(link(&m, 2, key("c", "i", "s")), ALREADY);
    assert_eq!(
        block_on(m.find_linked_principal(&key("c", "i", "s"))),
        Ok(Some(pid(1)))
    );
    // 同じ本人の同じ鍵は Unchanged。一覧も記録も増えない
    assert_eq!(
        link(&m, 1, key("c", "i", "s")),
        Ok(IdentityLinkOutcome::Unchanged)
    );
    assert_eq!(
        block_on(m.list_external_identities(&pid(1))).unwrap().len(),
        1
    );
    assert_eq!(*m.records.lock().unwrap(), 1);
    // 同じ接続 ID の別 subject・別 issuer は拒否
    assert_eq!(link(&m, 1, key("c", "i", "s2")), ALREADY);
    assert_eq!(link(&m, 1, key("c", "i2", "s")), ALREADY);
    // 別の接続は連結できる
    assert_eq!(
        link(&m, 1, key("c2", "i", "s")),
        Ok(IdentityLinkOutcome::Linked)
    );
    assert_eq!(
        block_on(m.list_external_identities(&pid(1))).unwrap().len(),
        2
    );
    assert_eq!(*m.records.lock().unwrap(), 2);
    // 引き当てと一覧が一致し、未知の本人・鍵は空
    assert_eq!(
        block_on(m.find_linked_principal(&key("c2", "i", "s"))),
        Ok(Some(pid(1)))
    );
    assert_eq!(
        block_on(m.find_linked_principal(&key("x", "i", "s"))),
        Ok(None)
    );
    assert!(
        block_on(m.list_external_identities(&pid(9)))
            .unwrap()
            .is_empty()
    );
}

/// `IDLK-18`・`SESS-29`: 要約は引数の本人の分だけで、件数は鍵の一覧と一致する（〔モック〕）。
#[test]
fn summaries_are_scoped_to_the_given_principal() {
    let m = Model::default();
    assert_eq!(
        link(&m, 1, key("c1", "i", "s1")),
        Ok(IdentityLinkOutcome::Linked)
    );
    assert_eq!(
        link(&m, 1, key("c2", "i", "s2")),
        Ok(IdentityLinkOutcome::Linked)
    );
    assert_eq!(
        link(&m, 2, key("c3", "i", "s3")),
        Ok(IdentityLinkOutcome::Linked)
    );
    let got = block_on(m.list_linked_identity_summaries(&pid(1))).unwrap();
    let keys = block_on(m.list_external_identities(&pid(1))).unwrap();
    assert_eq!(got.len(), keys.len());
    let ids: Vec<&str> = got.iter().map(|s| s.connection_id().as_str()).collect();
    assert!(ids.contains(&"c1") && ids.contains(&"c2"));
    assert!(!ids.contains(&"c3"));
    // 未知の本人は空で、区別しない
    assert!(
        block_on(m.list_linked_identity_summaries(&pid(9)))
            .unwrap()
            .is_empty()
    );
    // Debug は接続 ID・issuer・subject の目印を出さない
    for s in &got {
        let d = format!("{s:?}{s:#?}");
        assert!(
            !d.contains("c1") && !d.contains("s1") && !d.contains("i\""),
            "{d}"
        );
    }
}

/// 要約の既定の実装を確かめる参照モデル。`list_linked_identity_summaries` を上書きしない
/// （`list_external_identities` だけを持つ。`fail` が真なら `StoreError::Unknown` を返す）。
struct DefaultModel {
    rows: Vec<(PrincipalId, ExternalIdentityKey)>,
    fail: bool,
}

impl IdentityLinkStore for DefaultModel {
    fn link_external_identity(
        &self,
        _: Recorded<ExternalIdentityLink>,
    ) -> impl Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn find_linked_principal(
        &self,
        _: &ExternalIdentityKey,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        std::future::ready(Ok(None))
    }

    fn list_external_identities(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send {
        let r = if self.fail {
            Err(StoreError::Unknown)
        } else {
            Ok(self
                .rows
                .iter()
                .filter(|(p, _)| p == principal)
                .map(|(_, k)| k.clone())
                .collect())
        };
        std::future::ready(r)
    }
}

/// `IDLK-18`・`SESS-29`: 既定の実装は本人の分だけを 1 対 1 で返し、未知の本人は空、誤りはそのまま返す（〔モック〕）。
#[test]
fn default_summaries_follow_the_key_list() {
    let m = DefaultModel {
        rows: vec![
            (pid(1), key("c1", "i", "s1")),
            (pid(1), key("c2", "i", "s2")),
            (pid(2), key("c3", "i", "s3")),
        ],
        fail: false,
    };
    let got = block_on(m.list_linked_identity_summaries(&pid(1))).unwrap();
    let keys = block_on(m.list_external_identities(&pid(1))).unwrap();
    assert_eq!(got.len(), keys.len());
    let ids: Vec<&str> = got.iter().map(|s| s.connection_id().as_str()).collect();
    assert!(ids.contains(&"c1") && ids.contains(&"c2") && !ids.contains(&"c3"));
    assert!(
        block_on(m.list_linked_identity_summaries(&pid(9)))
            .unwrap()
            .is_empty()
    );
    let f = DefaultModel {
        rows: vec![],
        fail: true,
    };
    assert_eq!(
        block_on(f.list_linked_identity_summaries(&pid(1))),
        Err(StoreError::Unknown)
    );
}

#[test]
fn stored_link_returns_given_values_and_summary_copies_only_allowed() {
    let k = key("c", "i", "s");
    for last in [None, Some(30_i64)] {
        let l = ExternalIdentityLink::new(pid(1), k.clone());
        let row = StoredIdentityLink::new(l, 10, last);
        assert_eq!(row.principal(), &pid(1));
        assert_eq!(row.key(), &k);
        assert_eq!(row.linked_at_ms(), 10);
        assert_eq!(row.last_login_at_ms(), last);
        let sum = LinkedIdentitySummary::from_stored(&row);
        assert_eq!(sum.connection_id(), k.connection_id());
        assert_eq!(sum.linked_at_ms(), Some(10));
        assert_eq!(sum.last_login_at_ms(), last);
    }
    // new は時刻を持たない（値が渡されていないことを表す）。
    let s = LinkedIdentitySummary::new(k.connection_id().clone());
    assert_eq!((s.linked_at_ms(), s.last_login_at_ms()), (None, None));
}
