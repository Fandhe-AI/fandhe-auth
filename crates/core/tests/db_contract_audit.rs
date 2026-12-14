//! TASK-611 1/4: 監査の追記の操作が対象・詳細・接続元を受け取る（AUDB-50）。
//!
//! 〔モック〕。形の確認だけで、AUDB-50 の充足の根拠にならない。保存と読み返しの契約テストは #846。

use std::future::Future;
use std::net::IpAddr;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    AuditActor, AuditDetail, AuditKind, AuditSource, AuditStore, AuditTarget, NewAuditEntry,
    PrincipalId, StoreError,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 追記だけを積む。読み出しの関数で取り出した値だけを保存する。
type Saved = (
    &'static str,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<&'static str>,
    Option<(IpAddr, Option<IpAddr>)>,
    i64,
);

struct Mock(Mutex<Vec<Saved>>);

impl AuditStore for Mock {
    fn append_audit_entry(
        &self,
        entry: &NewAuditEntry,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let actor = entry.actor().map(|a| match a {
            AuditActor::Principal(p) => p.as_bytes().to_vec(),
            _ => Vec::new(),
        });
        let target = entry.target().map(|t| match t {
            AuditTarget::Principal(p) => p.as_bytes().to_vec(),
            _ => Vec::new(),
        });
        self.0.lock().unwrap().push((
            entry.kind().as_str(),
            actor,
            target,
            entry.detail().map(|d| d.as_str()),
            entry.source().map(|s| (s.peer(), s.client())),
            entry.at_ms(),
        ));
        std::future::ready(Ok(()))
    }
}

#[test]
fn append_carries_all_fields() {
    let m = Mock(Mutex::new(Vec::new()));
    let pid = PrincipalId::new(vec![1, 2]).unwrap();
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    let client: IpAddr = "198.51.100.2".parse().unwrap();
    let full = NewAuditEntry::new(AuditKind::new("session_revoked").unwrap(), 10)
        .with_actor(AuditActor::Principal(pid.clone()))
        .with_target(AuditTarget::Principal(pid))
        .with_detail(AuditDetail::new("user_request").unwrap())
        .with_source(AuditSource::new(peer, Some(client)));
    let bare = NewAuditEntry::new(AuditKind::new("login_failed").unwrap(), 20);
    block_on(m.append_audit_entry(&full)).unwrap();
    block_on(m.append_audit_entry(&bare)).unwrap();
    let rows = m.0.lock().unwrap();
    assert_eq!(
        rows[0],
        (
            "session_revoked",
            Some(vec![1, 2]),
            Some(vec![1, 2]),
            Some("user_request"),
            Some((peer, Some(client))),
            10
        )
    );
    assert_eq!(rows[1], ("login_failed", None, None, None, None, 20));
}
