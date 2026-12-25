//! 通知の独自のクレーム名 2 つと `events` の独自のメンバー名 4 つ（`RVPG-13`・`D-2026-10-23-9`）。
//!
//! 持つのは `<iss>` に続く部分だけで、発行者は固定しない（`DPOL-48`）。最終の文字列は [`NoticeName::under`] で作る。
//! この定数があっても `RVPG-13` を満たしたことにはならず、検討中のままである（ACPT-7）。
//! 最終の文字列は暫定の値で、本番の最初の passkey の登録まで変わりうる（`D-2026-10-23-7`・`D-2026-10-27-2`）。
//! 変わる場合に変わるのは `<iss>` の部分だけ（spec の書き手の読み）。
//! 置き場と名前は提案で、人の確認待ち（`LIB-15`）。

use super::LogoutTokenBuildError;

/// 独自の名前の `<iss>` に続く部分。欄は非公開で、値はこの module の定数だけ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoticeName(&'static str);

pub(crate) const SESSIONS_CLAIM: NoticeName = NoticeName("/claims/sessions");
pub(crate) const STATE_VERSION_CLAIM: NoticeName = NoticeName("/claims/state_version");
pub(crate) const SESSION_REVOKED_EVENT: NoticeName = NoticeName("/event/session-revoked");
pub(crate) const PRINCIPAL_DELETED_EVENT: NoticeName = NoticeName("/event/principal-deleted");
pub(crate) const PRINCIPAL_SUSPENDED_EVENT: NoticeName = NoticeName("/event/principal-suspended");
pub(crate) const PRINCIPAL_ENABLED_EVENT: NoticeName = NoticeName("/event/principal-enabled");

impl NoticeName {
    /// `iss` に続けた最終の名前を返す。JSON へのエスケープはしないので、書くときに呼び出し元が行う。
    /// - 前提: `iss` は末尾に `/` を付けない発行者の識別子。
    /// - エラー: `iss` が空か末尾が `/` のとき、またはパスに `//` ができるときは、直さずに拒否する
    ///   （`//` の拒否は〔提案〕で人の確認待ち）。
    pub(crate) fn under(self, iss: &str) -> Result<String, LogoutTokenBuildError> {
        if iss.is_empty() || iss.ends_with('/') {
            return Err(LogoutTokenBuildError);
        }
        let name = format!("{iss}{}", self.0);
        if has_double_slash(&name) {
            return Err(LogoutTokenBuildError);
        }
        Ok(name)
    }
}

/// スキームの区切りより後ろに `//` があるか（`RVPG-13`）。`http`・`https` 以外で始まる値は全体を見る。
fn has_double_slash(name: &str) -> bool {
    match name.split_once("://") {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http") =>
        {
            // 区切りの直後の `/`（`https:///x`）も `//` に当たる。
            rest.starts_with('/') || rest.contains("//")
        }
        _ => name.contains("//"),
    }
}

#[cfg(test)]
mod tests;
