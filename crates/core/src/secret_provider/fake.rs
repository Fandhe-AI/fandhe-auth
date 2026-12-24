//! `SecretProvider` の代替アダプター（`TASK-722` 4/8。`HOST-3`・`HOST-5`・`LIB-7`）。
//!
//! 接続ごとに、成功・`SecretError` の各種別・応答なしを選んで返す。未登録の接続と空の秘密は `Missing` で、
//! 契約に反する振る舞い（空の秘密で `Ok`・別の接続）は持たない。
//! 試験ビルドだけの module で、公開 API にも feature にも出さない（`DPOL-28`）。
//! 名前・置き場・ロックが毒されたときの種別は〔提案〕で人の確認待ち（`ACPT-7`）。〔モック〕の合格を確定に数えない。
//! `Debug`・`Default`・`Clone` を持たず、毒されたロックは成功に倒さない。
//! この型に掛ける契約テストと変異は `contract_tests` が持つ。

use std::collections::HashMap;
use std::future::Future;
use std::sync::Mutex;

use fandhe_auth_secret::SecretString;

use super::{ConnectionSecrets, SecretError, SecretProvider};
use crate::external_login::ConnectionId;

/// 1 つの接続の呼び出しで返す結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Injected {
    /// 登録した秘密を `Ok` で返す。
    Provide,
    /// `Err` を返す。
    Fail(SecretError),
    /// 解決しない future を返す（応答なし）。
    NoResponse,
}

/// 同じ列挙から `ALL_FAILURES` と wildcard なしの match を作る。
/// `SecretError` に種別を足して列挙に足し忘れると、コンパイルが失敗する。
macro_rules! all_failures {
    ($($kind:ident),+ $(,)?) => {
        /// 即座に返る失敗の全部。応答なしは解決しないので含めない。
        pub(crate) const ALL_FAILURES: [Injected; [$(SecretError::$kind),+].len()] =
            [$(Injected::Fail(SecretError::$kind)),+];
        const _: fn(SecretError) = |e| match e {
            $(SecretError::$kind)|+ => {}
        };
    };
}

all_failures!(Missing, Unavailable, Timeout, PermissionDenied);

/// 接続ごとの行。
struct Entry {
    secret: SecretString,
    outcome: Injected,
}

/// 接続ごとに決めた結果を返す代替アダプター。
pub(crate) struct FakeSecretProvider {
    entries: Mutex<HashMap<ConnectionId, Entry>>,
    requests: Mutex<Vec<ConnectionId>>,
}

impl FakeSecretProvider {
    /// 渡した接続を全て `Provide` で登録する。
    pub(crate) fn new(connections: impl IntoIterator<Item = (ConnectionId, SecretString)>) -> Self {
        let entries = connections
            .into_iter()
            .map(|(id, secret)| {
                let outcome = Injected::Provide;
                (id, Entry { secret, outcome })
            })
            .collect();
        Self {
            entries: Mutex::new(entries),
            requests: Mutex::new(Vec::new()),
        }
    }

    /// 登録済みの接続の結果を切り替える。未登録なら panic する（黙って無視しない）。
    pub(crate) fn set_outcome(&self, conn: &ConnectionId, outcome: Injected) {
        let found = self
            .entries
            .lock()
            .expect("fake entries lock poisoned")
            .get_mut(conn)
            .map(|entry| entry.outcome = outcome)
            .is_some();
        // guard を手放してから panic する（ロックを毒さない）。
        assert!(found, "connection is not registered in the fake");
    }

    /// 登録済みの接続の秘密を差し替える（回転の代役）。結果の指定は変えない。未登録なら panic する。
    pub(crate) fn replace_secret(&self, conn: &ConnectionId, secret: SecretString) {
        let found = self
            .entries
            .lock()
            .expect("fake entries lock poisoned")
            .get_mut(conn)
            .map(|entry| entry.secret = secret)
            .is_some();
        // guard を手放してから panic する（ロックを毒さない）。
        assert!(found, "connection is not registered in the fake");
    }

    /// 要求された接続 ID（呼ばれた順）。
    pub(crate) fn requests(&self) -> Vec<ConnectionId> {
        self.requests
            .lock()
            .expect("fake requests lock poisoned")
            .clone()
    }

    /// 要求を記録して結果を決める。`None` は応答なし。
    fn answer(&self, conn: &ConnectionId) -> Option<Result<ConnectionSecrets, SecretError>> {
        let Ok(mut requests) = self.requests.lock() else {
            return Some(Err(SecretError::Unavailable));
        };
        requests.push(conn.clone());
        drop(requests);
        let Ok(entries) = self.entries.lock() else {
            return Some(Err(SecretError::Unavailable));
        };
        let Some(entry) = entries.get(conn) else {
            return Some(Err(SecretError::Missing));
        };
        match entry.outcome {
            Injected::Provide if entry.secret.expose().is_empty() => {
                Some(Err(SecretError::Missing))
            }
            Injected::Provide => Some(Ok(ConnectionSecrets::new(
                conn.clone(),
                entry.secret.clone(),
            ))),
            Injected::Fail(e) => Some(Err(e)),
            Injected::NoResponse => None,
        }
    }
}

impl SecretProvider for FakeSecretProvider {
    /// 結果は呼び出しの時点で決まる（poll の時点ではない）。
    fn connection_secrets(
        &self,
        conn: &ConnectionId,
    ) -> impl Future<Output = Result<ConnectionSecrets, SecretError>> + Send {
        let ready = self.answer(conn);
        async move {
            match ready {
                Some(result) => result,
                None => std::future::pending().await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    fn id(value: &str) -> ConnectionId {
        ConnectionId::new(value).unwrap()
    }

    // 秘密値は実行時に作る（固定の秘密らしい文字列をソースに置かない）。
    fn value(n: u32) -> SecretString {
        SecretString::new(format!("val-{n}"))
    }

    fn two() -> FakeSecretProvider {
        FakeSecretProvider::new([(id("a"), value(6 * 7)), (id("b"), value(7 * 8))])
    }

    fn outcome_of(p: &FakeSecretProvider, conn: &str) -> Option<SecretError> {
        run(p.connection_secrets(&id(conn))).err()
    }

    #[test]
    fn host3_each_connection_gets_only_its_own_secret() {
        let p = two();
        for (conn, n) in [("a", 6 * 7), ("b", 7 * 8)] {
            let got = run(p.connection_secrets(&id(conn))).unwrap();
            assert_eq!(got.connection_id(), &id(conn));
            assert!(
                got.client_secret().expose() == value(n).expose(),
                "secret differs from the requested connection's"
            );
        }
    }

    #[test]
    fn host3_unregistered_and_empty_are_missing() {
        let p = FakeSecretProvider::new([(id("a"), SecretString::new(String::new()))]);
        assert_eq!(outcome_of(&p, "a"), Some(SecretError::Missing));
        assert_eq!(outcome_of(&p, "zzz"), Some(SecretError::Missing));
    }

    #[test]
    fn host5_every_failure_reaches_caller() {
        let p = two();
        for failure in ALL_FAILURES {
            let Injected::Fail(want) = failure else {
                panic!("ALL_FAILURES holds a non-failure");
            };
            p.set_outcome(&id("a"), failure);
            assert_eq!(outcome_of(&p, "a"), Some(want));
        }
    }

    #[test]
    fn host5_failure_stays_on_its_connection() {
        let p = two();
        for failure in ALL_FAILURES {
            p.set_outcome(&id("a"), failure);
            assert!(outcome_of(&p, "a").is_some());
            assert_eq!(outcome_of(&p, "b"), None);
            p.set_outcome(&id("a"), Injected::Provide);
            assert_eq!(outcome_of(&p, "a"), None);
        }
    }

    #[test]
    #[should_panic(expected = "connection is not registered in the fake")]
    fn set_outcome_rejects_unregistered_connection() {
        two().set_outcome(&id("zzz"), Injected::Provide);
    }

    fn returns(got: Result<ConnectionSecrets, SecretError>, n: u32) -> bool {
        got.is_ok_and(|s| s.client_secret().expose() == value(n).expose())
    }

    #[test]
    fn host6_replace_changes_only_later_calls_of_that_connection() {
        let p = two();
        p.replace_secret(&id("a"), value(9 * 9));
        assert!(returns(run(p.connection_secrets(&id("a"))), 9 * 9));
        assert!(returns(run(p.connection_secrets(&id("b"))), 7 * 8));
    }

    #[test]
    fn host6_call_made_before_replace_keeps_previous_value() {
        let p = two();
        let a = id("a");
        let earlier = p.connection_secrets(&a);
        p.replace_secret(&a, value(9 * 9));
        assert!(returns(run(earlier), 6 * 7));
    }

    #[test]
    #[should_panic(expected = "connection is not registered in the fake")]
    fn replace_secret_rejects_unregistered_connection() {
        two().replace_secret(&id("zzz"), value(9 * 9));
    }

    #[test]
    fn host24_no_response_stays_pending() {
        let p = two();
        p.set_outcome(&id("a"), Injected::NoResponse);
        let a = id("a");
        let mut f = pin!(p.connection_secrets(&a));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..3 {
            assert!(f.as_mut().poll(&mut cx).is_pending());
        }
    }

    #[test]
    fn poisoned_locks_fail_closed() {
        fn poison<T: Send>(m: &Mutex<T>) {
            std::thread::scope(|s| {
                let j = s.spawn(|| {
                    let _g = m.lock().unwrap();
                    panic!("poison");
                });
                assert!(j.join().is_err());
            });
        }
        let p = two();
        poison(&p.entries);
        assert_eq!(outcome_of(&p, "a"), Some(SecretError::Unavailable));
        let p = two();
        poison(&p.requests);
        assert_eq!(outcome_of(&p, "a"), Some(SecretError::Unavailable));
    }

    #[test]
    fn records_requested_ids_in_order() {
        let p = two();
        assert!(p.requests().is_empty());
        for conn in ["b", "zzz", "a"] {
            let _ = run(p.connection_secrets(&id(conn)));
        }
        assert_eq!(p.requests(), [id("b"), id("zzz"), id("a")]);
    }

    #[test]
    fn host25_send_sync() {
        fn assert_send<T: Send>(_: &T) {}
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<FakeSecretProvider>();
        assert_send(&two().connection_secrets(&id("a")));
    }
}
