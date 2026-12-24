//! 接続に絞った外向き通信の口で要求を 1 回送り、応答を受けられる形かまで確かめる（`PLG-22`・`HOST-9`）。

use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_core::outbound_http::{
    ConnectionOutbound, OutboundError, OutboundHttp, OutboundMethod, OutboundRequest,
    OutboundResponse,
};
use fandhe_auth_secret::SecretString;

/// `url` へ本文・ヘッダの無い GET を 1 回だけ送る。条件と戻り値は [`send_once`]。
pub(crate) async fn get_once<H: OutboundHttp + ?Sized>(
    http: &ConnectionOutbound<'_, H>,
    connection_id: &ConnectionId,
    url: String,
    max_body_len: usize,
) -> Result<OutboundResponse, PluginError> {
    let request = OutboundRequest::new(OutboundMethod::Get, url);
    send_once(http, connection_id, request, max_body_len).await
}

/// `url` へ form の本文を持つ POST を 1 回だけ送る。条件と戻り値は [`send_once`]。
///
/// `authorization` は `Some` のときだけ同じ名前のヘッダに載せる。値は URL に載せない。
pub(crate) async fn post_form_once<H: OutboundHttp + ?Sized>(
    http: &ConnectionOutbound<'_, H>,
    connection_id: &ConnectionId,
    url: String,
    authorization: Option<SecretString>,
    body: SecretString,
    max_body_len: usize,
) -> Result<OutboundResponse, PluginError> {
    let mut request = OutboundRequest::new(OutboundMethod::Post, url)
        .with_header(
            "content-type",
            SecretString::new("application/x-www-form-urlencoded"),
        )
        .with_header("accept", SecretString::new("application/json"))
        .with_body(body);
    if let Some(value) = authorization {
        request = request.with_header("authorization", value);
    }
    send_once(http, connection_id, request, max_body_len).await
}

/// 要求を 1 回だけ送る。再試行せず、`Location` は読まない。
///
/// - 前提: `connection_id` は要求を出す接続の ID。`http` の接続と違えば送らない（`IdpUnavailable`）。
/// - 戻り値: 状態が 200 で、本文が `max_body_len` バイト以下の応答。
/// - エラー: 通信の失敗と 5xx は `IdpUnavailable`。それ以外の状態・大きさの超過・受けられない形は `InvalidResponse`。
///
/// 大きさの検査は受信の後で、受信中の上限と打ち切り時間は `http` の実装が持つ。
async fn send_once<H: OutboundHttp + ?Sized>(
    http: &ConnectionOutbound<'_, H>,
    connection_id: &ConnectionId,
    request: OutboundRequest,
    max_body_len: usize,
) -> Result<OutboundResponse, PluginError> {
    // 別の接続の口との取り違えは、許可リスト外と同じく送信前に拒否する（`HOST-8`）。
    if http.connection_id() != connection_id {
        return Err(plugin_error(OutboundError::Denied));
    }
    let response = http.send(request).await.map_err(plugin_error)?;
    match response.status() {
        200 => {}
        500..=599 => return Err(PluginError::IdpUnavailable),
        _ => return Err(PluginError::InvalidResponse),
    }
    if response.body().expose().len() > max_body_len {
        return Err(PluginError::InvalidResponse);
    }
    Ok(response)
}

// `OutboundError` は `non_exhaustive`。未知の種別も必ず誤りにする。
fn plugin_error(error: OutboundError) -> PluginError {
    match error {
        // 絞った口は 3xx を `Redirected` で返す。5xx 以外の非 200 の応答と同じに扱う。
        OutboundError::InvalidResponse | OutboundError::Redirected => PluginError::InvalidResponse,
        _ => PluginError::IdpUnavailable,
    }
}
