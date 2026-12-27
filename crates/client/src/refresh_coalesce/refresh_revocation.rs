//! Provider へ refresh の失効を求める口（RFC 7009。TASK-325）。
//!
//! この crate は通信しないので、実装は組込み先が持つ。口の名前は仮称。

use std::future::Future;

use fandhe_auth_secret::SecretString;

/// refresh の失効の要求が成功しなかった理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefreshRevocationFailed {
    /// Provider が要求を断った（クライアント認証の誤り・他のクライアントのトークン・未対応など）。
    Refused,
    /// 上以外（5xx・時間切れ・切断・読めない応答）。refresh は有効なまま残りうる。
    Unavailable,
}

/// refresh の失効を求める口。既定の実装は置かない（HOST-23）。
///
/// 実装が守る条件（型では保証できない）:
/// - 値は本文で送り、URL に載せない。TLS を検証し、リダイレクトを追わない。値を保持も記録もしない。
/// - 有限の時間で返す。同じ値の出し直しは、回数を限って実装が行ってよい（RFC 7009）。
/// - 不明なトークンにも成功が返る（OPRV-53）。`Ok` は要求が受け入れられたことだけを意味する。
pub trait RefreshRevocationPort {
    /// 提示した refresh の失効を求める。
    fn revoke_refresh(
        &self,
        refresh: &SecretString,
    ) -> impl Future<Output = Result<(), RefreshRevocationFailed>>;
}
