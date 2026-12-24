//! 1 つの接続に絞った外向き通信の口（`HOST-8`・`HOST-9`・`PLG-20`・`PLG-22`。名前・置き場は〔提案〕で人の確認待ち）。
//!
//! 誤りを防ぐための絞り込みで、同じプロセスの悪意のあるコードからの隔離ではない（`PLG-22`）。
//! この型があることは `HOST-8`・`HOST-9` を満たしたことを意味しない（`ACPT-7`）。

use std::fmt;

use super::{OutboundAllowlist, OutboundError, OutboundHttp, OutboundRequest, OutboundResponse};
use crate::external_login::ConnectionId;

/// 接続の許可リストを通った要求だけを内側の口へ渡す [`OutboundHttp`]。
///
/// - 組込み先が作って Plugin に渡す。内側の口と許可リストは取り出せない。
/// - [`send`](OutboundHttp::send) は許可リスト外なら内側を呼ばず [`OutboundError::Denied`] を返す。内側の誤りはそのまま返す。
/// - 内側の応答が 300〜399 なら応答を捨てて [`OutboundError::Redirected`] を返す。再送しない。
/// - 要求を出す接続との照合は、受け取る側が [`connection_id`](Self::connection_id) で行う。
/// - `Debug` は接続 ID だけを出す（`SECR-23`）。
///
/// ```
/// use fandhe_auth_core::external_login::ConnectionId;
/// use fandhe_auth_core::outbound_http::*;
/// use fandhe_auth_secret::SecretString;
///
/// struct Fixed;
/// impl OutboundHttp for Fixed {
///     async fn send(&self, _req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
///         Ok(OutboundResponse::new(200, vec![], SecretString::new("ok")))
///     }
/// }
/// let id = ConnectionId::new("a").unwrap();
/// let allowlist = OutboundAllowlist::new(id, ["https://idp.example/token"]).unwrap();
/// let http = Fixed;
/// let scoped = ConnectionOutbound::new(&allowlist, &http);
/// assert_eq!(scoped.connection_id().as_str(), "a");
/// ```
///
/// 構造体リテラルでは作れず、内側の口も読めない。
///
/// ```compile_fail
/// use fandhe_auth_core::outbound_http::*;
/// fn f<'a, H: OutboundHttp>(allowlist: &'a OutboundAllowlist, http: &'a H) {
///     let _ = ConnectionOutbound { allowlist, http };
/// }
/// ```
///
/// ```compile_fail
/// use fandhe_auth_core::outbound_http::*;
/// fn f<'a, H: OutboundHttp>(scoped: ConnectionOutbound<'a, H>) -> &'a H {
///     scoped.http
/// }
/// ```
pub struct ConnectionOutbound<'a, H: ?Sized> {
    allowlist: &'a OutboundAllowlist,
    http: &'a H,
}

impl<'a, H: OutboundHttp + ?Sized> ConnectionOutbound<'a, H> {
    /// 接続の許可リストと、組込み先の実装から作る。
    pub fn new(allowlist: &'a OutboundAllowlist, http: &'a H) -> Self {
        Self { allowlist, http }
    }

    /// 絞り先の接続の ID。
    pub fn connection_id(&self) -> &ConnectionId {
        self.allowlist.connection_id()
    }
}

impl<H: OutboundHttp + ?Sized> OutboundHttp for ConnectionOutbound<'_, H> {
    async fn send(&self, req: OutboundRequest) -> Result<OutboundResponse, OutboundError> {
        self.allowlist.check(&req)?;
        let response = self.http.send(req).await?;
        // `Location` を Plugin に渡すと、許可リストの外へ追える。
        if (300..=399).contains(&response.status()) {
            return Err(OutboundError::Redirected);
        }
        Ok(response)
    }
}

impl<H: ?Sized> fmt::Debug for ConnectionOutbound<'_, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionOutbound")
            .field("connection_id", self.allowlist.connection_id())
            .finish_non_exhaustive()
    }
}
