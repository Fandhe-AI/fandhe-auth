//! 個別失効の送信先（一覧の form の送信先）の経路名を、組込み先の設定で受ける型（`SESS-29`・`TASK-231`）。
//!
//! 送信先は未定（`D-2026-10-17-54` の持ち越し）で、確定は `TASK-35` で利用者が決める。本体は経路の文字列も既定値も持たない。
//! 経路の登録・Gate の登録・form の描画は組込み先（残る義務は `docs/records/task-231-session-list.md`）。
//! 名前・置き場・形の検査の細目は仮称で人の確認待ち（`LIB-15`）。

use crate::url_syntax::char_ok;

#[cfg(test)]
mod tests;

/// 形を検査した個別失効の経路。
///
/// 組込み先は [`as_str`](Self::as_str) の値を経路の登録と form の `action` の両方に使い、CSRF の Gate の対象に置いて
/// 除外のパスに入れない（`CSRF-5`・`CSRF-20`）。ほかの経路との重なりは検査しない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnRevokeRoute(String);

/// 経路の形が不正。渡された値も理由も持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InvalidOwnRevokeRoute;

impl std::fmt::Display for InvalidOwnRevokeRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid own-session revocation route")
    }
}

impl std::error::Error for InvalidOwnRevokeRoute {}

impl OwnRevokeRoute {
    /// 設定の値を検査して受ける。直して受けることはしない。
    ///
    /// - 受ける形: `/` で始まり `/` だけでない。空（`//`）・`.`・`..` のセグメントが無い。
    /// - 拒む文字: `?`・`#`・`%`・`'` と、`url_syntax::char_ok` が通さない文字（空白・制御文字・非 ASCII・`\`・`"`・`<` など）。
    /// - 理由: 値は form の `action` にもなるので、別 origin と読まれうる形を拒む。描画側のエスケープの代わりにはしない。
    pub(crate) fn new(raw: &str) -> Result<Self, InvalidOwnRevokeRoute> {
        let shape_ok = raw.starts_with('/')
            && raw != "/"
            && !raw.contains("//")
            && !raw.split('/').any(|seg| seg == "." || seg == "..");
        let chars_ok = raw
            .bytes()
            .all(|b| char_ok(b) && !matches!(b, b'?' | b'#' | b'%' | b'\''));
        if shape_ok && chars_ok {
            Ok(Self(raw.to_owned()))
        } else {
            Err(InvalidOwnRevokeRoute)
        }
    }

    /// 経路の登録と form の `action` に使う値。
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// 要求が個別失効の送信か。`POST` と経路の完全一致だけで、正規化しない（`CSRF-4`）。
    pub(crate) fn matches(&self, method: &str, path: &str) -> bool {
        method == "POST" && path == self.0
    }
}
