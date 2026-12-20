//! TASK-751 4/8: 連結の一意性の契約の形が crate の外から使える（`IDLK-2`・`IDLK-3`・`AUDB-74`。〔モック〕）。
//!
//! 試験の中だけの逐次の参照モデルで、doc の契約の分岐を 1 回ずつ確かめる。メモリ実装（5/8）・同時の試験（5/8）・
//! 契約テスト（7/8）の代わりではなく、`IDLK-2` を満たした根拠にならない（`ACPT-7`）。

use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ChangeKind, ExternalIdentityKey, ExternalIdentityLink, ExternalIdentityUnlink,
    IdentityLinkOutcome, IdentityLinkStore, IdentityUnlinkOutcome, LinkedIdentitySummary,
    PrincipalId, Recorded, Rejection, StoreError, StoredIdentityLink,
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
    /// passkey を持つ本人（試験用。`IDLK-8` の残る手段の数え方を確かめる）。
    passkeys: Mutex<Vec<PrincipalId>>,
    /// 接続が無効な接続 ID（試験用。残る手段に数えない）。
    invalid: Mutex<Vec<String>>,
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

    fn unlink_external_identity(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
    ) -> impl Future<Output = Result<IdentityUnlinkOutcome, StoreError>> + Send {
        let (u, recs) = unlink.into_parts();
        assert_eq!(recs[0].kind(), ChangeKind::Unlink);
        // 判定・削除・記録を 1 回のロックの中で行う（IDLK-8・AUDB-2）。
        let mut rows = self.rows.lock().unwrap();
        let invalid = self.invalid.lock().unwrap();
        let has_passkey = self.passkeys.lock().unwrap().contains(u.principal());
        let r = match rows
            .iter()
            .position(|(p, k)| p == u.principal() && k == u.key())
        {
            None => Ok(IdentityUnlinkOutcome::NotLinked),
            Some(i) => {
                let remaining = rows
                    .iter()
                    .enumerate()
                    .filter(|(j, (p, k))| {
                        *j != i
                            && p == u.principal()
                            && !invalid.iter().any(|c| c == k.connection_id().as_str())
                    })
                    .count();
                if remaining + usize::from(has_passkey) == 0 {
                    Err(StoreError::Rejected(Rejection::LastLoginMethod))
                } else {
                    rows.remove(i);
                    *self.records.lock().unwrap() += recs.len();
                    Ok(IdentityUnlinkOutcome::Unlinked)
                }
            }
        };
        std::future::ready(r)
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

fn unlink(m: &Model, p: u8, k: ExternalIdentityKey) -> Result<IdentityUnlinkOutcome, StoreError> {
    block_on(m.unlink_external_identity(Recorded::new(
        ExternalIdentityUnlink::new(pid(p), k),
        ChangeKind::Unlink,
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

const LAST: Result<IdentityUnlinkOutcome, StoreError> =
    Err(StoreError::Rejected(Rejection::LastLoginMethod));

/// `IDLK-8`・`AUDB-74`: 解除の分岐（〔モック〕。契約テスト 5/6 の代わりではなく、充足の根拠にならない。`ACPT-7`）。
#[test]
fn unlink_branches_follow_the_documented_rules() {
    let m = Model::default();
    link(&m, 1, key("c1", "i", "s1")).unwrap();
    link(&m, 1, key("c2", "i", "s2")).unwrap();
    // 連結 2 件の本人が 1 件を解除: 引き当て・一覧・記録が変わる
    assert_eq!(
        unlink(&m, 1, key("c1", "i", "s1")),
        Ok(IdentityUnlinkOutcome::Unlinked)
    );
    assert_eq!(
        block_on(m.find_linked_principal(&key("c1", "i", "s1"))),
        Ok(None)
    );
    assert_eq!(
        block_on(m.list_external_identities(&pid(1))).unwrap().len(),
        1
    );
    assert_eq!(*m.records.lock().unwrap(), 3);
    // 残り 1 件で passkey 無し: 拒否。行も記録も変わらない
    assert_eq!(unlink(&m, 1, key("c2", "i", "s2")), LAST);
    assert_eq!(
        block_on(m.list_external_identities(&pid(1))).unwrap().len(),
        1
    );
    assert_eq!(*m.records.lock().unwrap(), 3);
    // 同じ状態で passkey 有りなら解除できる
    m.passkeys.lock().unwrap().push(pid(1));
    assert_eq!(
        unlink(&m, 1, key("c2", "i", "s2")),
        Ok(IdentityUnlinkOutcome::Unlinked)
    );
    assert_eq!(*m.records.lock().unwrap(), 4);
    // 解除の後、同じ鍵を連結し直せる
    assert_eq!(
        link(&m, 1, key("c1", "i", "s1")),
        Ok(IdentityLinkOutcome::Linked)
    );
}

#[test]
fn unlink_does_not_count_invalid_connections_as_remaining() {
    let m = Model::default();
    link(&m, 1, key("c1", "i", "s1")).unwrap();
    link(&m, 1, key("c2", "i", "s2")).unwrap();
    m.invalid.lock().unwrap().push("c2".to_owned());
    assert_eq!(unlink(&m, 1, key("c1", "i", "s1")), LAST);
    assert_eq!(*m.records.lock().unwrap(), 2);
}

#[test]
fn unlink_of_missing_or_foreign_link_is_not_linked_and_changes_nothing() {
    let m = Model::default();
    link(&m, 1, key("c1", "i", "s1")).unwrap();
    link(&m, 1, key("c2", "i", "s2")).unwrap();
    // 未連結の鍵と、別の本人の鍵は区別しない
    assert_eq!(
        unlink(&m, 1, key("c9", "i", "s9")),
        Ok(IdentityUnlinkOutcome::NotLinked)
    );
    assert_eq!(
        unlink(&m, 2, key("c1", "i", "s1")),
        Ok(IdentityUnlinkOutcome::NotLinked)
    );
    assert_eq!(
        block_on(m.find_linked_principal(&key("c1", "i", "s1"))),
        Ok(Some(pid(1)))
    );
    assert_eq!(*m.records.lock().unwrap(), 2);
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

    fn unlink_external_identity(
        &self,
        _: Recorded<ExternalIdentityUnlink>,
    ) -> impl Future<Output = Result<IdentityUnlinkOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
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

/// 解除の既定の実装を確かめる参照モデル。`unlink_external_identity` を上書きしない
/// （ほかの操作は行と記録の件数を持つだけで、既定の実装が何も変えないことを見るための器）。
struct UnlinkDefaultModel {
    rows: Mutex<Vec<(PrincipalId, ExternalIdentityKey)>>,
    records: Mutex<usize>,
}

impl IdentityLinkStore for UnlinkDefaultModel {
    fn link_external_identity(
        &self,
        link: Recorded<ExternalIdentityLink>,
    ) -> impl Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send {
        let (l, recs) = link.into_parts();
        self.rows
            .lock()
            .unwrap()
            .push((l.principal().clone(), l.key().clone()));
        *self.records.lock().unwrap() += recs.len();
        std::future::ready(Ok(IdentityLinkOutcome::Linked))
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
}

/// `IDLK-8`・`AUDB-74`・`HOST-23`: 解除の既定の実装（上書きしない型）は `Ok(Unsupported)` を返し、
/// 行も記録も変えない。`Unsupported` は「解除していない」で、`Unlinked`・`NotLinked` とは別の結果（〔モック〕）。
#[test]
fn default_unlink_is_unsupported_and_changes_nothing() {
    let m = UnlinkDefaultModel {
        rows: Mutex::new(vec![]),
        records: Mutex::new(0),
    };
    block_on(m.link_external_identity(Recorded::new(
        ExternalIdentityLink::new(pid(1), key("c1", "i", "s1")),
        ChangeKind::Link,
    )))
    .unwrap();
    let before_rows = m.rows.lock().unwrap().clone();
    let before_records = *m.records.lock().unwrap();
    assert_eq!(before_rows.len(), 1);

    // 連結済みの鍵・連結の無い鍵・ほかの本人の鍵のいずれでも、結果は Unsupported のまま。
    for (p, k) in [
        (1, key("c1", "i", "s1")),
        (1, key("c9", "i", "s9")),
        (2, key("c1", "i", "s1")),
    ] {
        let got = block_on(m.unlink_external_identity(Recorded::new(
            ExternalIdentityUnlink::new(pid(p), k),
            ChangeKind::Unlink,
        )));
        assert_eq!(got, Ok(IdentityUnlinkOutcome::Unsupported));
        assert_ne!(got, Ok(IdentityUnlinkOutcome::Unlinked));
        assert_ne!(got, Ok(IdentityUnlinkOutcome::NotLinked));
    }
    assert_eq!(*m.rows.lock().unwrap(), before_rows);
    assert_eq!(*m.records.lock().unwrap(), before_records);
    assert_eq!(
        block_on(m.list_external_identities(&pid(1))).unwrap(),
        vec![key("c1", "i", "s1")]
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
