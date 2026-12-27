//! 秘密の提供のポート `SecretProvider`（`HOST-3`）と、接続ごとの秘密の入れ物。
//!
//! 呼ぶ側は本体（または Plugin に渡す前の本体）、実装する側は組込み先である。本体は秘密の保管の実装を持たず、
//! この契約越しに接続 ID を渡して秘密を受ける。I/O・非同期ランタイム・ログを持たない（`DPOL-1`・`HOST-22`）。
//!
//! 非同期の形は `HOST-21` の追記（`D-2026-11-21-8`）に従い、特定のランタイムに依存しない。
//! `dyn` の取り方は未決（`TASK-714`）で、この形は `dyn` では持てない。
//!
//! 状態: module 名・型名・失敗の種別 4 つは今のまま公開する（`D-2026-12-24-9`）。この module があることは
//! `HOST-3`・`HOST-4` を満たしたことを意味しない（`ACPT-7`）。
//!
//! 範囲は接続の秘密の口（`connection_secrets`）だけである。鍵の材料（署名鍵・`sub` の導出の鍵・HMAC の鍵・KEK）は、
//! 用途ごとに処理を頼む口に分け、鍵そのものを返す汎用の口は作らない（`D-2026-12-19-6`）。
//! 名前・引数・用途の一覧は未決のため、ここには置かない。
//!
//! 失敗の扱い（`HOST-5`）は `external_login` の crate 内の `connection_secrets` module に置く。
//! 代替アダプター（4/8）は試験ビルドだけの `fake` に置く。
//! 回転（`HOST-6`）の義務は [`SecretProvider`]、本体の振る舞いは上の `connection_secrets` module に書く。
//! ログと試験の記録の走査（6/8）は試験ビルドだけの `external_login` の `connection_secrets_secrecy_tests` に置く。
//! 契約テストと変異（`HOST-24`・`HOST-25`。7/8）は試験ビルドだけの `contract_tests` に置く。
//! 組込み先が流す契約テストは `fandhe-auth-db-tests` の `secret_provider`。
//! 使い方・行と試験の対応・残りは `docs/records/task-722-secret-provider.md`。
//!
//! 使い方の例（同期の模擬実装。ランタイムなしで poll する）:
//! ```
//! use std::future::Future;
//! use std::task::{Context, Poll, Waker};
//! use fandhe_auth_core::external_login::ConnectionId;
//! use fandhe_auth_core::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};
//! use fandhe_auth_secret::SecretString;
//!
//! struct One;
//! impl SecretProvider for One {
//!     fn connection_secrets(
//!         &self,
//!         conn: &ConnectionId,
//!     ) -> impl Future<Output = Result<ConnectionSecrets, SecretError>> + Send {
//!         let r = if conn.as_str() == "c1" {
//!             Ok(ConnectionSecrets::new(conn.clone(), SecretString::new(format!("v{}", 6 * 7))))
//!         } else {
//!             Err(SecretError::Missing)
//!         };
//!         std::future::ready(r)
//!     }
//! }
//!
//! let p = One;
//! let c = ConnectionId::new("c1").unwrap();
//! let mut fut = std::pin::pin!(p.connection_secrets(&c));
//! let mut cx = Context::from_waker(Waker::noop());
//! let Poll::Ready(Ok(s)) = fut.as_mut().poll(&mut cx) else { panic!() };
//! assert_eq!(s.connection_id().as_str(), "c1");
//! ```
//! 構造体リテラルでは作れない（欄は非公開）。陽性対照は `new`:
//! ```
//! use fandhe_auth_core::external_login::ConnectionId;
//! use fandhe_auth_core::secret_provider::ConnectionSecrets;
//! use fandhe_auth_secret::SecretString;
//! let _ = ConnectionSecrets::new(ConnectionId::new("c").unwrap(), SecretString::new(format!("v{}", 6 * 7)));
//! ```
//! ```compile_fail
//! use fandhe_auth_core::external_login::ConnectionId;
//! use fandhe_auth_core::secret_provider::ConnectionSecrets;
//! use fandhe_auth_secret::SecretString;
//! let _ = ConnectionSecrets {
//!     connection_id: ConnectionId::new("c").unwrap(),
//!     client_secret: SecretString::new(format!("v{}", 6 * 7)),
//! };
//! ```
//! `Default` を持たない:
//! ```compile_fail
//! use fandhe_auth_core::secret_provider::ConnectionSecrets;
//! let _ = ConnectionSecrets::default();
//! ```
//! `Display` を持たない（`SECR-12`）:
//! ```compile_fail
//! use fandhe_auth_core::secret_provider::ConnectionSecrets;
//! fn show(s: &ConnectionSecrets) -> String { format!("{}", s) }
//! ```
//! 外の crate から `SecretError` を網羅 match できない（`non_exhaustive`）。陽性対照は `_` つきの match:
//! ```
//! use fandhe_auth_core::secret_provider::SecretError;
//! fn f(e: SecretError) -> u8 { match e { SecretError::Missing => 1, _ => 0 } }
//! assert_eq!(f(SecretError::Missing), 1);
//! ```
//! ```compile_fail
//! use fandhe_auth_core::secret_provider::SecretError;
//! fn f(e: SecretError) -> u8 {
//!     match e {
//!         SecretError::Missing => 1,
//!         SecretError::Unavailable => 2,
//!         SecretError::Timeout => 3,
//!         SecretError::PermissionDenied => 4,
//!     }
//! }
//! ```

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use crate::external_login::ConnectionId;

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
pub(crate) mod fake;

/// 接続ごとの秘密を返すポート（`HOST-3`）。実装は組込み先。
///
/// 呼ぶ側が渡すのは接続 ID だけで、保管全体・DB 全体への参照は取らず返さない。
/// Plugin に `SecretProvider` そのものを渡さない（`PLG-20`・`HOST-21` の追記）。
///
/// 実装側の義務:
/// - 当該の接続の秘密だけを返す。
/// - 存在しない・無効化された接続 ID には `Err` を返し、空の秘密で `Ok` を返さない。
/// - 期限を自分で持ち、超えたら [`SecretError::Timeout`] を返す（`HOST-5` の追記）。
/// - panic で失敗を表さない。
/// - 回転（`HOST-6`）: 更新した後の呼び出しには更新後の秘密を返し、更新中に得られなければ `Err` を返す（`HOST-5`）。
///   更新の前に取得済みの呼び出しは、その値のまま終わってよい。旧い秘密を IdP がいつまで受けるかは
///   組込み先の運用で、本体は数値を持たない。
///
/// 既定の実装つきのメソッドは置かない（`HOST-23` の追記に沿い、安全側の既定も置かない。この repo の選択）。
pub trait SecretProvider: Send + Sync {
    /// 接続 ID の秘密を引く。戻りの future は `Send`（`HOST-25` の前提）。
    fn connection_secrets(
        &self,
        conn: &ConnectionId,
    ) -> impl Future<Output = Result<ConnectionSecrets, SecretError>> + Send;
}

/// 1 つの接続の秘密の入れ物。中身は外部 IdP の client secret だけ。
///
/// 秘密なしでは作れない（`Option`・`Default` を置かない）。取り出しは
/// [`SecretString::expose`] の 1 経路に残す（`SECR-16`）。
/// `Debug` は固定文字列で、接続 ID も出さない（`SECR-11`）。`Display`・`Serialize`・`Clone`・`PartialEq` は実装しない。
/// 秘密値を持つ型の一覧の対象（`SECR-10`・`SECR-29`）。
#[non_exhaustive]
pub struct ConnectionSecrets {
    connection_id: ConnectionId,
    client_secret: SecretString,
}

impl ConnectionSecrets {
    /// 接続 ID と client secret から作る。
    pub fn new(connection_id: ConnectionId, client_secret: SecretString) -> Self {
        Self {
            connection_id,
            client_secret,
        }
    }

    /// この入れ物がどの接続のものか。要求した接続との照合に使う（`HOST-25`）。
    pub fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// client secret への参照。値の取り出しは [`SecretString::expose`] だけ。
    pub fn client_secret(&self) -> &SecretString {
        &self.client_secret
    }
}

impl fmt::Debug for ConnectionSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectionSecrets(<redacted>)")
    }
}

/// 秘密の提供の誤り。種別だけを持ち、文字列・接続 ID・原因・値を持たない（`HOST-5` の追記・`SECR-23`）。
///
/// 種別は内部の診断用で、利用者への応答に区別を出さず、外向きは他の失敗と同じ形にする（`HOST-5`・`THRT-25`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretError {
    /// 欠落。存在しない接続 ID。〔提案〕無効化された接続 ID もここに写す（写し方は人の確認待ち）。
    Missing,
    /// 接続障害。保管先に接続できない・途中で切れた。
    Unavailable,
    /// 組込み先が持つ期限の内に得られなかった。期限の値は組込み先の設定で、本体は数値を持たない。
    /// 保管庫の応答なしもここに含め、別の種別にしない（`HOST-5` の 2026-11-21 追記・`D-2026-12-24-7` の (3)(b)）。
    Timeout,
    /// 保管先が権限なしとして拒んだ。
    PermissionDenied,
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "connection secret missing",
            Self::Unavailable => "connection secret store unavailable",
            Self::Timeout => "connection secret request timed out",
            Self::PermissionDenied => "connection secret access denied",
        })
    }
}

impl std::error::Error for SecretError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};

    // SECR-10・SECR-29・SECR-30: 試験用の入れ物も秘密値を SecretString で持つ。
    #[derive(Debug)]
    struct Two {
        a: SecretString,
        b: SecretString,
    }

    impl SecretProvider for Two {
        fn connection_secrets(
            &self,
            conn: &ConnectionId,
        ) -> impl Future<Output = Result<ConnectionSecrets, SecretError>> + Send {
            let r = match conn.as_str() {
                "a" => Ok(ConnectionSecrets::new(conn.clone(), self.a.clone())),
                "b" => Ok(ConnectionSecrets::new(conn.clone(), self.b.clone())),
                _ => Err(SecretError::Missing),
            };
            std::future::ready(r)
        }
    }

    fn provider() -> Two {
        // 値は実行時に作る（固定の秘密らしい文字列をソースに置かない）。
        Two {
            a: SecretString::new(format!("val-{}", 6 * 7)),
            b: SecretString::new(format!("val-{}", 7 * 8)),
        }
    }

    fn poll_now<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    #[test]
    fn host3_returns_only_requested_connection() {
        let p = provider();
        let a = ConnectionId::new("a").unwrap();
        let s = poll_now(p.connection_secrets(&a)).unwrap();
        assert_eq!(s.connection_id(), &a);
        // 失敗時に値を panic 出力へ出さない（SECR-23・SECR-26・SECR-27）。
        assert!(
            s.client_secret().expose() == p.a.expose(),
            "returned secret differs from the requested connection's"
        );
        assert!(
            s.client_secret().expose() != p.b.expose(),
            "returned secret equals another connection's"
        );
    }

    #[test]
    fn host3_unknown_connection_is_err() {
        let p = provider();
        let x = ConnectionId::new("zzz").unwrap();
        assert!(matches!(
            poll_now(p.connection_secrets(&x)),
            Err(SecretError::Missing)
        ));
    }

    #[test]
    fn host4_debug_is_fixed() {
        let p = provider();
        let a = ConnectionId::new("a").unwrap();
        let s = poll_now(p.connection_secrets(&a)).unwrap();
        for out in [format!("{s:?}"), format!("{s:#?}")] {
            assert_eq!(out, "ConnectionSecrets(<redacted>)");
            assert!(!out.contains(p.a.expose()));
        }
        // 派生 Debug の入れ物（Two）でも値が出ない（SECR-13・SECR-30）。
        let t = format!("{p:?} {p:#?}");
        assert!(!t.contains(p.a.expose()) && !t.contains(p.b.expose()));
        #[derive(Debug)]
        struct Holder {
            _s: ConnectionSecrets,
        }
        let h = format!("{:?}", Holder { _s: s });
        assert!(!h.contains(p.a.expose()));
    }

    // 種別の一覧はここ 1 か所。ALL と wildcard なしの match を同じ列挙から作るため、
    // 種別を足してここに足さなければ match がコンパイルで落ち、足せば ALL にも入る。
    // ただしモジュール doc の `SecretError` の compile_fail の doctest も同じ種別を手書きで列挙している。
    // 種別を足すときはそちらも直す（直さないと腕の不足で失敗し続け、`non_exhaustive` が外れても検出できない）。
    macro_rules! all_kinds {
        ($($kind:ident),+ $(,)?) => {
            const ALL: [SecretError; [$(stringify!($kind)),+].len()] = [$(SecretError::$kind),+];

            // 同じ名前の重複は unreachable_patterns で落とす。
            #[deny(unreachable_patterns)]
            const _: fn(SecretError) = |e| match e {
                $(SecretError::$kind => (),)+
            };
        };
    }

    all_kinds!(Missing, Unavailable, Timeout, PermissionDenied);

    macro_rules! assert_not_impl {
        ($t:ty: $($bound:tt)+) => {
            const _: fn() = || {
                trait AmbiguousIfImpl<A> {
                    fn some_item() {}
                }
                impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
                impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
                let _ = <$t as AmbiguousIfImpl<_>>::some_item;
            };
        };
    }

    // HOST-6: 入れ物を複製して呼び出しの後へ残す口を持たない。
    assert_not_impl!(ConnectionSecrets: Clone);

    // HOST-5・SECR-23: 外部の文字列・原因から作れない。
    assert_not_impl!(SecretError: Default);
    assert_not_impl!(SecretError: std::str::FromStr);
    assert_not_impl!(SecretError: From<String>);
    assert_not_impl!(SecretError: From<&'static str>);
    assert_not_impl!(SecretError: From<std::io::Error>);

    #[test]
    fn host5_secret_error_display_and_debug_are_fixed() {
        // 長さを ALL に揃える（zip の黙った切り捨てを防ぐ）。
        let expected: [(&str, &str); ALL.len()] = [
            ("connection secret missing", "Missing"),
            ("connection secret store unavailable", "Unavailable"),
            ("connection secret request timed out", "Timeout"),
            ("connection secret access denied", "PermissionDenied"),
        ];
        for (e, (display, debug)) in ALL.into_iter().zip(expected) {
            assert_eq!(e.to_string(), display);
            assert_eq!(format!("{e:?}"), debug);
            assert_eq!(format!("{e:#?}"), debug);
        }
    }

    #[test]
    fn host5_secret_error_carries_no_value_or_source() {
        fn assert_error<T: std::error::Error + Copy + Send + Sync + 'static>() {}
        assert_error::<SecretError>();
        assert_eq!(std::mem::size_of::<SecretError>(), 1);
        for e in ALL {
            assert!(std::error::Error::source(&e).is_none());
        }
    }

    struct Failing(SecretError);

    impl SecretProvider for Failing {
        fn connection_secrets(
            &self,
            _conn: &ConnectionId,
        ) -> impl Future<Output = Result<ConnectionSecrets, SecretError>> + Send {
            std::future::ready(Err(self.0))
        }
    }

    #[test]
    fn host5_secret_error_kind_reaches_caller() {
        let a = ConnectionId::new("a").unwrap();
        for e in ALL {
            let got = poll_now(Failing(e).connection_secrets(&a));
            assert!(
                matches!(got, Err(k) if k == e),
                "caller received a different result"
            );
        }
    }

    #[test]
    fn host25_future_is_send() {
        fn assert_send<T: Send>(_: &T) {}
        fn assert_send_sync<T: Send + Sync>() {}
        let p = provider();
        let a = ConnectionId::new("a").unwrap();
        assert_send(&p.connection_secrets(&a));
        assert_send_sync::<ConnectionSecrets>();
    }
}
