//! refresh を Provider で失効させる口。更新が保存を捨てた値とログアウトで使う（TASK-325。OCL-56・AUDB-19・AUDB-20）。
//! この crate は通信しないので、実装は組込み先が持つ。名前は仮称。

use std::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

/// refresh の失効（RFC 7009）を 1 回求める口。既定の実装は置かない（HOST-23）。
///
/// 実装が守る条件（型では保証できない）:
/// - 値は本文で送り、URL に載せない。TLS を検証し、リダイレクトを追わない。値を保持も記録もしない。
/// - 有限の時間で返す。
/// - 失効させるのは渡した refresh とその系列だけ。本人の全セッションを失効させる口をつながない
///   （再ログインで捨てた場合に、新しいログインまで切れる）。
/// - `Ok` は Provider が失効の成功を答えたときだけ。401・400・429・5xx・時間切れ等は `Err`。
/// - 入口は 1 回しか呼ばない。再試行するなら実装が呼ばれている間に有限回で行う（Claude の案）。
pub trait RefreshRevocationPort {
    /// `refresh` とその系列の失効を求める。
    fn revoke_refresh(
        &self,
        refresh: &SecretString,
    ) -> impl Future<Output = Result<(), RefreshRevocationFailed>>;
}

/// 失効の口の失敗。内容（応答・接続先）は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefreshRevocationFailed {
    /// 失効の成功を確かめられなかった。refresh は Provider で有効なまま残りうる。
    NotConfirmed,
}

impl fmt::Display for RefreshRevocationFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RefreshRevocationFailed::NotConfirmed => "refresh token revocation was not confirmed",
        })
    }
}

impl std::error::Error for RefreshRevocationFailed {}
